"""Учение только на одноразовых контейнерах. Рабочие настройки не читаются."""
import base64
import hashlib
import http.client
import json
import os
import secrets
import ssl
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit, parse_qs

net = 'sso-drill-' + secrets.token_hex(5)
pg = 'postgres:16-alpine'
api = 'sso-ops:drill'
containers = []
env = dict(os.environ, POSTGRES_PASSWORD=secrets.token_hex(24),
           SSO_ENCRYPTION_KEY=secrets.token_hex(32), SSO_NEW_ENCRYPTION_KEY=secrets.token_hex(32))
env['PGPASSWORD'] = env['POSTGRES_PASSWORD']
login = dict(username='operator', password=secrets.token_hex(24)+'Aa!')
db = ['psql','-X','-v','ON_ERROR_STOP=1','-U','postgres','-d','postgres','-Atqc']

def check(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def docker(*args, data=None, fail=False):
    p = subprocess.run(['docker',*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=100)
    check((p.returncode != 0)==fail, 'Docker: '+args[0]+' '+p.stderr.decode(errors='replace')[:240])
    return p.stdout

def start(name,*args):
    cid=docker('run','-d','--network',net,'--network-alias',name,'--name',net+'-'+name,*args).decode().strip()
    containers.append(cid)

def port(name,n=8080):
    return int(docker('port',net+'-'+name,str(n)+'/tcp').split(b':')[-1])

def sql(name,q):
    return docker('exec',net+'-'+name,*db,q).decode().strip()

def wait(fn,seconds=75):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            if fn():return
        except (RuntimeError,OSError,http.client.HTTPException):
            pass
        time.sleep(.6)
    raise RuntimeError('Истекло ожидание '+str(fn.__code__.co_firstlineno))

def call(p,path,body=None,cookies=None,headers=None,ctx=None):
    c=http.client.HTTPConnection('127.0.0.1',p,timeout=4) if not ctx else http.client.HTTPSConnection('127.0.0.1',p,context=ctx,timeout=4)
    h=dict(headers or {})
    if cookies:
        h['Origin']='http://127.0.0.1:'+str(p)
        h['Cookie']='; '.join(k+'='+v for k,v in cookies.items())
        h['X-CSRF-Token']=cookies['sso_csrf']
    if isinstance(body,dict):
        body=json.dumps(body)
        h['Content-Type']='application/json'
    elif body is not None:h['Content-Type']='application/x-www-form-urlencoded'
    try:
        c.request('GET' if body is None else 'POST',path,body,h)
        r=c.getresponse()
        jar=dict(v.split(';')[0].split('=',1) for k,v in r.getheaders() if k.lower()=='set-cookie')
        return r.status,r.read(),jar,{k.lower():v for k,v in r.getheaders()}
    finally:c.close()

def issue(p):
    status,_,cookies,_=call(p,'/api/v1/auth/login',login)
    check(status==200 and 'sso_session' in cookies,'Вход')
    verifier=secrets.token_urlsafe(48)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    params=dict(client_id='drill',redirect_uri='https://app.example/callback')
    q=urlencode(dict(params,response_type='code',scope='openid',state='test',code_challenge_method='S256',code_challenge=challenge))
    s,_,_,h=call(p,'/oauth2/authorize?'+q,cookies=cookies)
    check(s==302,'Авторизация')
    code=parse_qs(urlsplit(h['location']).query)['code'][0]
    s,b,_,_=call(p,'/oauth2/token',urlencode(dict(params,grant_type='authorization_code',code=code,code_verifier=verifier)))
    check(s==200,'Обмен кода')
    tokens=json.loads(b)
    check('id_token' in tokens and call(p,'/oauth2/userinfo',headers={'Authorization':'Bearer '+tokens['access_token']})[0]==200,'Подпись и UserInfo')
    return cookies,tokens['refresh_token']

def certs(folder):
    def openssl(*args):
        subprocess.run(['openssl',*args],cwd=folder,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','clients-ca.crt','-days','1','-subj','/CN=drill','-addext','keyUsage=critical,keyCertSign,cRLSign')
    for role,usage in [('server','serverAuth'),('client','clientAuth')]:
        (folder/'ext').write_text('subjectAltName=IP:127.0.0.1,DNS:api1,DNS:api2\nextendedKeyUsage='+usage+'\n')
        openssl('req','-new','-newkey','rsa:2048','-nodes','-keyout',role+'.key','-out','req','-subj','/CN='+role)
        openssl('x509','-req','-in','req','-CA','clients-ca.crt','-CAkey','ca.key','-CAcreateserial','-out',role+'.crt','-days','1','-extfile','ext')
    # В контейнер API передаются только серверная пара и открытый CA.
    public=folder/'api'
    public.mkdir()
    for file in ('server.crt','server.key','clients-ca.crt'):
        (public/file).write_bytes((folder/file).read_bytes())
    ctx=ssl.create_default_context(cafile=str(folder/'clients-ca.crt'))
    return ctx

def drill(folder):
    ctx=certs(folder)
    data=['--tmpfs','/var/lib/postgresql/data:rw,size=512m','-e','POSTGRES_PASSWORD']
    for name in ['primary','restore']:
        start(name,*data,pg)
    for name in ['primary','restore']:
        wait(lambda:sql(name,'select 1')=='1')
    print('PostgreSQL готов',flush=True)
    docker('exec',net+'-primary','sh','-ec',"""echo 'host replication postgres all scram-sha-256' >> "$PGDATA/pg_hba.conf" """)
    sql('primary','SELECT pg_reload_conf()')
    start('standby',*data,'-e','PGPASSWORD','-e','PGAPPNAME=standby',pg,'sh','-ec',
          'chown postgres "$PGDATA"; chmod 700 "$PGDATA"; su-exec postgres pg_basebackup -h primary -U postgres -R -D "$PGDATA" -X stream; exec su-exec postgres postgres')
    wait(lambda:sql('primary',"select count(*) from pg_stat_replication where state='streaming'")=='1')
    sql('primary',"alter system set synchronous_standby_names='*'")
    sql('primary','SELECT pg_reload_conf()')
    wait(lambda:sql('primary',"select count(*) from pg_stat_replication where sync_state='sync'")=='1')
    print('Синхронная реплика готова',flush=True)
    def target(host):
        env['SSO_DATABASE_URL']='postgres://postgres:'+env['PGPASSWORD']+'@'+host+'/postgres?sslmode=disable&target_session_attrs=read-write'
    target('primary,standby')
    common=['-e','SSO_DATABASE_URL','-e','SSO_ENCRYPTION_KEY']
    def serve(name,migrate='false'):
        start(name,*common,'-e','SSO_MIGRATE_ON_START='+migrate,'-e','SSO_METRICS_TLS_DIR=/certs','-v',str(folder/'api')+':/certs:ro','-p','127.0.0.1::8080','-p','127.0.0.1::9443',api)
        p=port(name)
        wait(lambda:call(p,'/health/ready')[0]==200)
        return p
    a=serve('api1','true')
    b=serve('api2')
    docker('exec','-i',net+'-api1','/app/sso-api','bootstrap-admin',data=json.dumps(dict(login,email='operator@example.org')).encode())
    # Для проверки OAuth используем отдельную запись без административной роли.
    sql('primary',"""INSERT INTO users(username,email,password_hash) SELECT 'drill-user','drill@example.org',password_hash FROM users WHERE username='operator'""")
    login['username']='drill-user'
    sql('primary',"""INSERT INTO oauth_clients(client_id,name,type,redirect_uris,allowed_scopes,skip_consent)
        VALUES('drill','drill','public','{https://app.example/callback}','{openid}',true)""")
    print('Две реплики готовы',flush=True)
    mp=port('api1',9443)
    try:call(mp,'/metrics',ctx=ctx)
    except ssl.SSLCertVerificationError:raise
    except (OSError,http.client.HTTPException):pass
    else:raise RuntimeError('Нет защиты mTLS')
    ctx.load_cert_chain(folder/'client.crt',folder/'client.key')
    check(call(a,'/metrics')[0] in (401,403),'RBAC')
    cfg=folder/'haproxy.cfg'
    cfg.write_text("""defaults
 mode http
 timeout connect 1s
 timeout client 10s
 timeout server 10s
frontend public
 bind :8080
 default_backend api
backend api
 balance roundrobin
 option httpchk GET /health/ready
 http-check expect status 200
 http-response set-header X-Replica %[srv_name]
 server a api1:8080 check inter 500ms fall 2 rise 2
 server b api2:8080 check inter 500ms fall 2 rise 2
""")
    start('lb','-p','127.0.0.1::8080','-v',str(cfg)+':/usr/local/etc/haproxy/haproxy.cfg:ro','haproxy:3.2-alpine')
    lb=port('lb')
    ready='/health/ready'
    wait(lambda:call(lb,ready)[0]==200)
    check({dict((k.lower(),v) for k,v in call(lb,ready)[3].items()).get('x-replica') for _ in range(6)}=={'a','b'},'Балансировка')
    cookies,refresh=issue(lb)
    check(call(b,'/api/v1/auth/logout',{},cookies)[0]==200,'Выход')
    metrics=call(mp,'/metrics',ctx=ctx)[1]
    check(all(k in metrics for k in (b'sso_route_duration_seconds_bucket',b'sso_pool_max',b'sso_queue_scrape_error 0')),'Сбор метрик')
    print('Вход, подпись, отзыв, балансировка, RBAC и mTLS проверены',flush=True)
    prom=folder/'prom'
    prom.mkdir()
    for filename in ['client.crt','client.key','clients-ca.crt']:
        (prom/('server-ca.crt' if filename=='clients-ca.crt' else filename)).write_bytes((folder/filename).read_bytes())
    for filename in ['operations-alerts.yml','storage-alerts.yml','prometheus.yml']:
        text=(Path(__file__).parent/filename).read_text(encoding='utf-8')
        (prom/filename).write_text(text.replace('interval: 15s','interval: 2s').replace('timeout: 8s','timeout: 1s').replace('for: 1m','for: 4s'),encoding='utf-8')
    start('prom','-p','127.0.0.1::9090','-v',str(prom)+':/etc/prometheus/tls:ro','prom/prometheus:v3.5.0','--config.file=/etc/prometheus/tls/prometheus.yml')
    mon=port('prom',9090)
    def query(expr):
        result=call(mon,'/api/v1/query?'+urlencode({'query':expr}))
        return result[0]==200 and bool(json.loads(result[1])['data']['result'])
    wait(lambda:query('sum(up{job="sso"}) == 2'))
    t=time.monotonic()
    docker('kill',net+'-api1')
    wait(lambda:all(call(lb,ready)[0]==200 for _ in range(5)))
    print('Потеря API, секунд',round(time.monotonic()-t,2),flush=True)
    t=time.monotonic()
    wait(lambda:query('ALERTS{alertname="SSOReplicaDown",alertstate="firing"}'))
    print('Prometheus обнаружил потерю реплики',flush=True)
    t=time.monotonic()
    docker('kill',net+'-primary')
    wait(lambda:call(lb,ready)[0]==503)
    docker('exec','-u','postgres',net+'-standby','pg_ctl','promote','-D','/var/lib/postgresql/data')
    wait(lambda:call(lb,ready)[0]==200)
    def revoked(p):
        check(call(p,'/api/v1/auth/sessions',cookies=cookies)[0]==401,'Восстановлена отозванная сессия')
        s,body,_,_=call(p,'/oauth2/token',urlencode(dict(grant_type='refresh_token',client_id='drill',refresh_token=refresh)))
        check(s==400 and json.loads(body)['error']=='invalid_grant','Восстановлен отозванный refresh')
    revoked(lb)
    issue(lb)
    print('Переключение БД с проверкой отзывов, секунд',round(time.monotonic()-t,2),flush=True)
    audit="select count(*) from audit_logs"
    n=int(sql('standby',audit))
    check(n>0,'Аудит пуст')
    dump=docker('exec',net+'-standby','pg_dump','-U','postgres','-Fc','postgres')
    t=time.monotonic()
    docker('exec','-i',net+'-restore','pg_restore','-U','postgres','-d','postgres','--exit-on-error','--single-transaction',data=dump)
    check(int(sql('restore',audit))==n,'Не совпадает аудит')
    target('restore')
    # Обрываем транзакцию после перешифрования данных, перед записью проверочного значения.
    sql('restore',"""CREATE FUNCTION drill_abort() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
      RAISE EXCEPTION 'drill'; END $$;
      CREATE TRIGGER drill_abort BEFORE UPDATE ON encryption_key_metadata FOR EACH ROW EXECUTE FUNCTION drill_abort()""")
    rotation=['run','--rm','--network',net,*common,'-e','SSO_NEW_ENCRYPTION_KEY',api,'rotate-encryption-key']
    digest='select md5(private_key_pem) from oidc_signing_keys order by id'
    before=sql('restore',digest)
    docker(*rotation,fail=True)
    check(before and sql('restore',digest)==before,'Частичная ротация')
    sql('restore','DROP TRIGGER drill_abort ON encryption_key_metadata;DROP FUNCTION drill_abort()')
    docker(*rotation)
    check(sql('restore',digest)!=before,'Ключи не обновлены')
    env['SSO_ENCRYPTION_KEY']=env['SSO_NEW_ENCRYPTION_KEY']
    restored=serve('recovered')
    revoked(restored)
    issue(restored)
    check(int(sql('restore',audit))>n,'Не пишется аудит')
    check(json.loads(call(restored,'/.well-known/jwks.json')[1])==json.loads(call(lb,'/.well-known/jwks.json')[1]),'Не совпадает JWKS')
    print('Восстановление, прерывание и повтор ротации, вход, JWKS и аудит, секунд',round(time.monotonic()-t,2))

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as root:
        docker('network','create',net)
        try:
            drill(Path(root))
        finally:
            for cid in reversed(containers):
                subprocess.run(['docker','rm','-fv',cid],stdout=subprocess.DEVNULL,check=False)
            docker('network','rm',net)
