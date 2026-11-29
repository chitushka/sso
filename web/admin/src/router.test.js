import { AxiosError } from 'axios'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'
import api from './api'
import router from './router'
import { useAuthStore } from './stores/auth'

describe('публичные страницы и восстановление сессии', () => {
  let calls
  beforeEach(async () => {
    setActivePinia(createPinia())
    calls = []
    api.defaults.adapter = async (config) => {
      calls.push(config)
      const status = config.url.endsWith('/logout') ? 503 : 401
      throw new AxiosError('запрос отклонён', 'ERR_BAD_REQUEST', config, null, { status, data: {}, config })
    }
    document.cookie = 'sso_session=; path=/; Max-Age=0'
    await router.push('/login')
  })

  for (const expiredCookie of [false, true]) {
    for (const target of ['/forgot-password', '/reset-password?token=example', '/verify-email?token=example']) {
      it(`открывает ${target} ${expiredCookie ? 'с истёкшей cookie' : 'без cookie'}`, async () => {
        if (expiredCookie) document.cookie = 'sso_session=expired; path=/'
        await router.push(target)
        expect(router.currentRoute.value.fullPath).toBe(target)
        expect(calls).toHaveLength(0)
        expect(useAuthStore().restored).toBe(false)
      })
    }
  }

  it('обрабатывает 401 восстановления в guard и сохраняет адрес продолжения', async () => {
    await router.push('/users')
    expect(calls).toHaveLength(1)
    expect(calls[0].url).toBe('/api/v1/auth/me')
    expect(calls[0].skipAuthRedirect).toBe(true)
    expect(router.currentRoute.value.path).toBe('/login')
    expect(router.currentRoute.value.query.continue).toBe('/users')
  })

  it('сохраняет пользователя при неудачном выходе', async () => {
    const auth = useAuthStore()
    auth.user = { id: 'current-user' }
    await expect(auth.logout()).rejects.toBeDefined()
    expect(auth.user.id).toBe('current-user')
  })
})
