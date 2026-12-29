import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { afterEach, describe, expect, it } from 'vitest'
import { AxiosError } from 'axios'
import api from '../api'
import i18n from '../i18n'
import { useAuthStore } from '../stores/auth'
import UsersView from './UsersView.vue'
import LoginView from './LoginView.vue'
import App from '../App.vue'

let wrapper
const originalAdapter = api.defaults.adapter
afterEach(() => { wrapper?.unmount(); api.defaults.adapter = originalAdapter })

function reject(config, status, code) {
  throw new AxiosError('Запрос отклонён', 'ERR_BAD_REQUEST', config, null, { status, data: { error: code }, config })
}
async function page(component, permissions = [], path = '/users') {
  const pinia = createPinia()
  setActivePinia(pinia)
  const auth = useAuthStore()
  auth.permissions = permissions
  auth.user = { id: 'user', username: 'user' }
  const router = createRouter({ history: createMemoryHistory(), routes: [
    { path: '/users', component: { template: '<div />' } },
    { path: '/login', component: { template: '<div />' } }
  ] })
  await router.push(path)
  wrapper = mount(component, { global: { plugins: [pinia, router, i18n] } })
  await flushPromises()
  return wrapper
}

describe('эффективные права и страницы пользователей', () => {
  it('показывает роль users:read и позволяет пройти список более 100 пользователей', async () => {
    const calls = []
    api.defaults.adapter = async config => {
      calls.push(config.url)
      const cursor = new URL(config.url, 'http://localhost').searchParams.get('cursor')
      const offset = cursor ? Number(cursor.split(',')[1]) + 1 : 0
      return { config, status: 200, data: Array.from({ length: Math.min(51, 120 - offset) }, (_, i) => ({ id: String(offset + i), created_at: '2026-01-01T00:00:00Z', username: `user-${offset + i}`, status: 'active' })) }
    }
    const view = await page(UsersView, ['users:read'])
    expect(view.findAll('tbody tr')).toHaveLength(50)
    expect(view.findAll('[aria-label="Страницы пользователей"] button')).toHaveLength(2)
    await view.findAll('[aria-label="Страницы пользователей"] button')[1].trigger('click'); await flushPromises()
    expect(view.text()).toContain('user-50')
    await view.findAll('[aria-label="Страницы пользователей"] button')[1].trigger('click'); await flushPromises()
    expect(view.findAll('tbody tr')).toHaveLength(20)
    expect(view.text()).toContain('user-119')
    expect(view.findAll('[aria-label="Страницы пользователей"] button')[1].attributes('disabled')).toBeDefined()
    expect(calls.map(x=>new URL(x,'http://localhost').searchParams.get('cursor'))).toEqual([null,'2026-01-01T00:00:00Z,49','2026-01-01T00:00:00Z,99'])
  })

  it('сохраняет список при отказе дополнительного API ролей', async () => {
    api.defaults.adapter = async config => {
      if (config.url === '/api/v1/roles') return reject(config, 403, 'permission denied')
      return { config, status: 200, data: [{ id: 'u', username: 'Доступный пользователь' }] }
    }
    const view = await page(UsersView, ['users:read', 'roles:read'])
    expect(view.text()).toContain('Доступный пользователь')
    expect(view.text()).toContain('Не удалось загрузить дополнительные роли или группы')
  })

  it('показывает в навигации только разрешённые административные разделы', async () => {
    const view = await page(App, ['users:read'])
    expect(view.find('a[href="/users"]').exists()).toBe(true)
    for (const target of ['/roles', '/groups', '/clients', '/ldap', '/audit', '/identity-providers']) {
      expect(view.find(`a[href="${target}"]`).exists()).toBe(false)
    }
  })

  it('сохраняет пользователей и закрывает панель ролей при отказе доступа', async () => {
    api.defaults.adapter = async config => {
      if (config.url.endsWith('/users/u/roles')) return reject(config, 403, 'permission denied')
      if (config.url === '/api/v1/roles') return { config, status: 200, data: [{ id: 'role', code: 'reader' }] }
      return { config, status: 200, data: [{ id: 'u', username: 'Доступный пользователь' }] }
    }
    const view = await page(UsersView, ['users:read', 'roles:read'])
    const rolesButton = view.findAll('button').find(button => button.text() === i18n.global.t('users.roles'))
    await rolesButton.trigger('click'); await flushPromises()
    expect(view.text()).toContain('Доступный пользователь')
    expect(view.find('.alert-danger').exists()).toBe(true)
    expect(view.find('input[type="checkbox"]').exists()).toBe(false)
  })
})

describe('состояние второго фактора', () => {
  for (const [status, code, expired] of [[401, 'mfa_context_expired', true], [401, 'invalid_mfa_code', false], [429, 'rate_limited', false], [503, 'mfa_unavailable', false]]) {
    it(`обрабатывает ${code} отдельно от перевода сообщения`, async () => {
      api.defaults.adapter = async config => {
        if (config.method === 'post') return reject(config, status, code)
        return { config, status: 200, data: [] }
      }
      const view = await page(LoginView, [], '/login?mfa=1')
      expect(view.find('input[autocomplete="one-time-code"]').exists()).toBe(true)
      await view.find('input').setValue('123456')
      await view.find('form').trigger('submit'); await flushPromises()
      expect(view.find('input[autocomplete="username"]').exists()).toBe(expired)
      expect(view.find('input[autocomplete="one-time-code"]').exists()).toBe(!expired)
      if (expired) expect(view.find('input[type="password"]').element.value).toBe('')
    })
  }
})
