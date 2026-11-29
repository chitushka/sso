import { defineStore } from 'pinia'
import api from '../api'

export const useAuthStore = defineStore('auth', {
	state: () => ({
		user: null,
 permissions: [],
		restored: false
	}),
	getters: {
		isAuthenticated: (s) => !!s.user,
		can: (s) => (permission) => s.permissions.includes(permission)
	},
	actions: {
 async loadPermissions() { const {data}=await api.get("/api/v1/auth/permissions",{skipAuthRedirect:true}); this.permissions=data },
		async restore() {
			if (this.restored) return
			try {
				const { data } = await api.get('/api/v1/auth/me', { skipAuthRedirect: true })
				this.user = data
 await this.loadPermissions()
			} catch {
				this.user = null
 this.permissions=[]
			} finally {
				this.restored = true
			}
		},
    async logout() {
      await api.post('/api/v1/auth/logout')
			this.user = null
 this.permissions=[]
    }
  }
})
