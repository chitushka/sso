import { createRouter, createWebHistory } from 'vue-router'
import { useAuthStore } from './stores/auth'
import LoginView from './views/LoginView.vue'
import DashboardView from './views/DashboardView.vue'
import UsersView from './views/UsersView.vue'
import RolesView from './views/RolesView.vue'
import GroupsView from './views/GroupsView.vue'
import ClientsView from './views/ClientsView.vue'
import LdapView from './views/LdapView.vue'
import AuditView from './views/AuditView.vue'
import ConsentView from './views/ConsentView.vue'
import AccountView from './views/AccountView.vue'
import IdentityProvidersView from './views/IdentityProvidersView.vue'
import ForgotPasswordView from './views/ForgotPasswordView.vue'
import ResetPasswordView from './views/ResetPasswordView.vue'
import VerifyEmailView from './views/VerifyEmailView.vue'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', component: LoginView, meta: { public: true } },
    { path: '/consent', component: ConsentView, meta: { public: true } },
    { path: '/forgot-password', component: ForgotPasswordView, meta: { public: true } },
    { path: '/reset-password', component: ResetPasswordView, meta: { public: true } },
    { path: '/verify-email', component: VerifyEmailView, meta: { public: true } },
    { path: '/', component: DashboardView },
    { path: '/users', component: UsersView, meta: { permission: 'users:read' } },
    { path: '/roles', component: RolesView, meta: { permission: 'roles:read' } },
    { path: '/groups', component: GroupsView, meta: { permission: 'groups:read' } },
    { path: '/clients', component: ClientsView, meta: { permission: 'oauth_clients:read' } },
    { path: '/ldap', component: LdapView, meta: { permission: 'ldap:read' } },
    { path: '/identity-providers', component: IdentityProvidersView, meta: { permission: 'identity_providers:read' } },
    { path: '/audit', component: AuditView, meta: { permission: 'audit:read' } },
    { path: '/account', component: AccountView }
  ]
})

router.beforeEach(async (to) => {
	if (to.meta.public) return
	const auth = useAuthStore()
	await auth.restore()
  if (!auth.isAuthenticated) {
    return { path: '/login', query: { continue: to.fullPath } }
  }
  if (to.meta.permission && !auth.can(to.meta.permission)) return {path:'/account'}
})

export default router
