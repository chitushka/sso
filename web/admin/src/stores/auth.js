import { defineStore } from 'pinia'
import api from '../api'

export const useAuthStore = defineStore('auth', {
	state: () => ({
		user: null,
		restored: false
	}),
	getters: {
		isAuthenticated: (s) => !!s.user
	},
	actions: {
		async restore() {
			if (this.restored) return
			try {
				const { data } = await api.get('/api/v1/auth/me', { skipAuthRedirect: true })
				this.user = data
			} catch {
				this.user = null
			} finally {
				this.restored = true
			}
		},
    async logout() {
      await api.post('/api/v1/auth/logout')
			this.user = null
    }
  }
})
