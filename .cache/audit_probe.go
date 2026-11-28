package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chitushka/sso/internal/account"
	"github.com/chitushka/sso/internal/app"
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/config"
	"github.com/chitushka/sso/internal/mailer"
	"github.com/chitushka/sso/internal/mfa"
	"github.com/chitushka/sso/internal/oauth"
	"github.com/chitushka/sso/internal/oidc"
	"github.com/chitushka/sso/internal/secrets"
	"github.com/chitushka/sso/internal/users"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func must(err error) { if err != nil { panic(err) } }
func opaque() string { r,_,e:=auth.NewSessionToken(); must(e); return r }
func codeFor(secret string) string {
	key,e:=base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); must(e)
	var b [8]byte; binary.BigEndian.PutUint64(b[:],uint64(time.Now().Unix()/30))
	h:=hmac.New(sha1.New,key); _,e=h.Write(b[:]); must(e); d:=h.Sum(nil); off:=d[len(d)-1]&15
	return fmt.Sprintf("%06d",(binary.BigEndian.Uint32(d[off:off+4])&0x7fffffff)%1000000)
}
type enrollGate struct { users.Repository; reached, release chan struct{} }
func(g enrollGate) SetMFA(ctx context.Context,id uuid.UUID,enabled bool,secret string)error{
	close(g.reached); <-g.release; return g.Repository.SetMFA(ctx,id,enabled,secret)
}
type clientGate struct { auth.JWTIssuer; reached, release chan struct{} }
func(g clientGate) IssueClientCredentialsToken(ctx context.Context,u users.User,cid,scope string)(string,time.Time,error){
	r,exp,e:=g.JWTIssuer.IssueClientCredentialsToken(ctx,u,cid,scope);close(g.reached);<-g.release;return r,exp,e
}
func main(){
	ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute);defer cancel()
	dsn:=os.Getenv("SSO_TEST_DATABASE_URL")
	if !strings.Contains(dsn,"127.0.0.1:55440/sso_test") { panic("требуется изолированная тестовая БД") }
	logger:=slog.New(slog.NewTextHandler(io.Discard,nil))
	keyText:="audit-test-encryption-key-at-least-32-characters"
	a,e:=app.New(ctx,config.Config{Env:"test",Database:config.DatabaseConfig{URL:dsn,MigrateOnStart:true},Security:config.SecurityConfig{EncryptionKey:keyText},Token:config.TokenConfig{AccessTTL:15*time.Minute,SessionTTL:time.Hour,RefreshTTL:time.Hour},OIDC:config.OIDCConfig{Issuer:"http://localhost:8080"}},logger,"audit");must(e);defer a.Close()
	server:=httptest.NewServer(a.Router());defer server.Close()
	pool,e:=pgxpool.New(ctx,dsn);must(e);defer pool.Close()
	uRepo:=users.NewPostgresRepository(pool); credentials:=account.NewPostgresTokenRepository(pool)
	recovery:=account.NewPostgresRecoveryCodeRepository(pool); hasher:=auth.NewArgon2idHasher()
	enc:=secrets.NewAESGCM(keyText); aud:=audit.NewPostgresRepository(pool); mail:=mailer.New(mailer.Config{},logger)
	acct:=account.NewService(uRepo,credentials,recovery,hasher,enc,mail,aud,"http://localhost:8080")
	issuer:=oidc.NewService("http://localhost:8080",oidc.NewPostgresKeyStore(pool,enc))
	sessions:=auth.NewPostgresSessionRepository(pool); clients:=oauth.NewPostgresRepository(pool,hasher)
	newUser:=func(status users.Status) users.User {
		h,e:=hasher.Hash("InitialPassword123!");must(e);name:="audit-"+uuid.NewString()
		u,e:=uRepo.Create(ctx,users.User{Username:name,Email:name+"@example.test",PasswordHash:&h,Status:status,Source:users.SourceLocal});must(e);return u
	}
	newSession:=func(u users.User)string {raw:=opaque();_,e:=sessions.Create(ctx,auth.Session{TokenHash:auth.HashSessionToken(raw),UserID:u.ID,AuthVersion:u.AuthVersion,ExpiresAt:time.Now().Add(time.Hour)});must(e);return raw}
	post:=func(path,session string,body any)(int,[]byte){
		b,e:=json.Marshal(body);must(e);req,e:=http.NewRequestWithContext(ctx,"POST",server.URL+path,bytes.NewReader(b));must(e)
		req.Header.Set("Content-Type","application/json");req.Header.Set("Origin",server.URL)
		if session!="" {req.AddCookie(&http.Cookie{Name:"sso_session",Value:session});req.AddCookie(&http.Cookie{Name:"sso_csrf",Value:"audit-csrf"});req.Header.Set("X-CSRF-Token","audit-csrf")}
		resp,e:=http.DefaultClient.Do(req);must(e);defer resp.Body.Close();data,e:=io.ReadAll(resp.Body);must(e);return resp.StatusCode,data
	}
	report:=map[string]any{}
	u:=newUser(users.StatusActive);session:=newSession(u)
	c,_,e:=clients.CreateClient(ctx,oauth.Client{ClientID:"audit-"+uuid.NewString(),Name:"Аудит",Type:oauth.ClientPublic,RedirectURIs:[]string{"https://client.example/cb"},PostLogoutRedirectURIs:[]string{},AllowedScopes:[]string{"openid","profile","email"},SkipConsent:true,Enabled:true});must(e)
	oauthSvc:=oauth.NewService(clients,uRepo,sessions,issuer,aud,hasher).WithIDTokenIssuer(issuer)
	_,e=pool.Exec(ctx,`UPDATE sessions SET created_at=now()-interval '1 day' WHERE token_hash=$1`,auth.HashSessionToken(session));must(e)
	digestInput:=oauth.AuthorizeInput{ResponseType:"code",ClientID:c.ClientID,RedirectURI:"https://client.example/cb",Scope:"openid",SessionToken:session,CodeChallenge:"challenge",CodeChallengeMethod:"S256"}
	// Для проверки стандартного потока используем настоящий PKCE S256.
	verifier:=strings.Repeat("a",43)
	// Хеш токена использует тот же SHA-256; переводим hex в base64url через готовую функцию ниже.
	digestInput.CodeChallenge=pkceChallenge(verifier)
	code,e:=oauthSvc.StartAuthorization(ctx,digestInput);must(e)
	tokens,e:=oauthSvc.Token(ctx,oauth.TokenInput{GrantType:"authorization_code",ClientID:c.ClientID,RedirectURI:digestInput.RedirectURI,Code:code.Code,CodeVerifier:verifier});must(e)
	_,e=issuer.VerifyOAuthAccessToken(ctx,tokens.AccessToken,c.ClientID);must(e)
	req,e:=http.NewRequestWithContext(ctx,"GET",server.URL+"/oauth2/userinfo",nil);must(e);req.Header.Set("Authorization","Bearer "+tokens.AccessToken)
	resp,e:=http.DefaultClient.Do(req);must(e);report["valid_oauth_token_userinfo_http"]=resp.StatusCode;resp.Body.Close()
	claims:=jwt.MapClaims{};_,_,e=jwt.NewParser().ParseUnverified(tokens.IDToken,claims);must(e)
	report["openid_only_id_token_contains_email"]=claims["email"]!=""
	report["auth_time_newer_than_actual_session"]=int64(claims["auth_time"].(float64))>time.Now().Add(-23*time.Hour).Unix()
	status,_:=post("/oauth2/consent",session,map[string]string{"client_id":c.ClientID,"scope":"openid"});report["consent_without_server_request_http"]=status
	newReset:=func(id uuid.UUID,purpose string)string{raw:=opaque();must(credentials.Create(ctx,id,purpose,account.HashToken(raw),time.Now().Add(time.Hour)));return raw}
	r1,r2:=newReset(u.ID,account.PurposePasswordReset),newReset(u.ID,account.PurposePasswordReset)
	must(acct.ResetPassword(ctx,r1,"ReplacementPassword123!","",""))
	report["older_reset_link_survives_password_reset"]=acct.ResetPassword(ctx,r2,"AnotherPassword123!","","")==nil
	r3:=newReset(u.ID,account.PurposePasswordReset);must(acct.ChangePassword(ctx,u.ID,"AnotherPassword123!","ChangedPassword123!"))
	report["reset_link_survives_password_change"]=acct.ResetPassword(ctx,r3,"ResetAfterChange123!","","")==nil
	r4:=newReset(u.ID,account.PurposePasswordReset);u,e=uRepo.FindByID(ctx,u.ID);must(e);u.Status=users.StatusBlocked;_,e=uRepo.Update(ctx,u);must(e)
	report["password_reset_accepts_blocked_user"]=acct.ResetPassword(ctx,r4,"BlockedPassword123!","","")==nil
	v:=newUser(users.StatusPending);verify:=newReset(v.ID,account.PurposeEmailVerify);v.Email="updated-"+v.Email;_,e=uRepo.Update(ctx,v);must(e);must(acct.VerifyEmail(ctx,verify));v,e=uRepo.FindByID(ctx,v.ID);must(e)
	report["old_email_link_verifies_replaced_email"]=v.EmailVerified&&v.Status==users.StatusActive
	m:=newUser(users.StatusActive);reached,release:=make(chan struct{}),make(chan struct{});var once sync.Once
	unblock:=func(){once.Do(func(){close(release)})};defer unblock()
	oldEnroll:=account.NewService(enrollGate{uRepo,reached,release},credentials,recovery,hasher,enc,mail,aud,"http://localhost:8080")
	done:=make(chan error,1);go func(){_,e:=oldEnroll.MFAEnroll(ctx,m.ID);done<-e}();<-reached
	enrolled,e:=acct.MFAEnroll(ctx,m.ID);must(e);otp:=codeFor(enrolled.Secret);_,e=acct.MFAActivate(ctx,m.ID,otp);must(e)
	m,e=uRepo.FindByID(ctx,m.ID);must(e);used,e:=acct.VerifyCode(ctx,m,otp);must(e);report["activation_totp_can_be_used_again"]=used
	mfaSession:=newSession(m);statuses:=map[int]int{}
	for range 15 {s,_:=post("/api/v1/auth/mfa/disable",mfaSession,map[string]string{"code":"not-a-valid-code"});statuses[s]++};report["mfa_disable_wrong_code_15_requests"]=statuses
	unblock();must(<-done);m,e=uRepo.FindByID(ctx,m.ID);must(e);report["stale_enroll_disables_activated_mfa"]=!m.MFAEnabled
	w:=newUser(users.StatusActive);must(sessions.RevokeAllByUser(ctx,w.ID));w,e=uRepo.FindByID(ctx,w.ID);must(e)
	adminJWT,_,e:=issuer.Issue(ctx,w);must(e);parsed,e:=issuer.VerifyAdminAccessToken(ctx,adminJWT);must(e)
	report["fresh_jwt_issued_at_not_after_cutoff"]=w.TokensInvalidBefore!=nil&&!parsed.IssuedAt.After(*w.TokensInvalidBefore)
	conf,secret,e:=clients.CreateClient(ctx,oauth.Client{ClientID:"audit-conf-"+uuid.NewString(),Name:"Аудит client_credentials",Type:oauth.ClientConfidential,RedirectURIs:[]string{},PostLogoutRedirectURIs:[]string{},AllowedScopes:[]string{"profile"},Enabled:true});must(e)
	cr,cl:=make(chan struct{}),make(chan struct{});clientSvc:=oauth.NewService(clients,uRepo,sessions,clientGate{issuer,cr,cl},aud,hasher)
	issued:=make(chan bool,1);go func(){r,e:=clientSvc.Token(ctx,oauth.TokenInput{GrantType:"client_credentials",ClientID:conf.ClientID,ClientSecret:secret,Scope:"profile"});issued<-e==nil&&r.AccessToken!=""}();<-cr
	conf.Enabled=false;_,e=clients.UpdateClient(ctx,conf);must(e);close(cl);report["client_credentials_issued_after_disable"]=<-issued
	logoutSession:=newSession(w)
	_,e=pool.Exec(ctx,`CREATE FUNCTION audit_probe_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='security.sessions.update' THEN RAISE EXCEPTION 'AUDIT_PRIVATE_MARKER'; END IF; RETURN NEW; END; $$; CREATE TRIGGER audit_probe_failure BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION audit_probe_failure()`);must(e)
	status,_=post("/api/v1/auth/logout",logoutSession,map[string]string{});saved,e:=sessions.FindByTokenHash(ctx,auth.HashSessionToken(logoutSession));must(e)
	report["logout_success_with_unrevoked_session"]=status==200&&saved.RevokedAt==nil
	_,e=pool.Exec(ctx,`DROP TRIGGER audit_probe_failure ON audit_logs; DROP FUNCTION audit_probe_failure()`);must(e)
	_,e=pool.Exec(ctx,`CREATE FUNCTION audit_probe_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='security.users.update' THEN RAISE EXCEPTION 'AUDIT_PRIVATE_MARKER'; END IF; RETURN NEW; END; $$; CREATE TRIGGER audit_probe_failure BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION audit_probe_failure()`);must(e)
	errReset:=newReset(w.ID,account.PurposePasswordReset);status,body:=post("/api/v1/auth/password/reset","",map[string]string{"token":errReset,"password":"NewPasswordForAudit123!"})
	report["password_reset_infrastructure_error_http"]=status;report["password_reset_exposes_database_error"]=bytes.Contains(body,[]byte("AUDIT_PRIVATE_MARKER"))
	_,e=pool.Exec(ctx,`DROP TRIGGER audit_probe_failure ON audit_logs; DROP FUNCTION audit_probe_failure()`);must(e)
	report["smtp_ignores_context_cancel_after_connect"]=smtpIgnoresCancel(logger)
	encoder:=json.NewEncoder(os.Stdout);encoder.SetIndent("","  ");must(encoder.Encode(report))
}

func smtpIgnoresCancel(logger *slog.Logger)bool{
	ln,e:=net.Listen("tcp","127.0.0.1:0");must(e);defer ln.Close()
	host,portText,e:=net.SplitHostPort(ln.Addr().String());must(e);port,e:=strconv.Atoi(portText);must(e)
	ctx,cancel:=context.WithCancel(context.Background());defer cancel();done:=make(chan error,1)
	go func(){done<-mailer.New(mailer.Config{Host:host,Port:port,From:"sso@example.test"},logger).Send(ctx,"user@example.test","Аудит","Тест")}()
	conn,e:=ln.Accept();must(e);defer conn.Close();cancel()
	select{case <-done:return false;case <-time.After(250*time.Millisecond):conn.Close();<-done;return true}
}
