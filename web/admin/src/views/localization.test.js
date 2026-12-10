import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, expect, it } from 'vitest'
import App from '../App.vue'
import api from '../api'
import router from '../router'
import i18n from '../i18n'
import { useAuthStore } from '../stores/auth'

let wrapper
let pinia
let calls
const originalAdapter = api.defaults.adapter
beforeEach(async () => {
  pinia = createPinia()
  setActivePinia(pinia)
  const auth = useAuthStore()
  auth.user = { id: 'operator', username: 'Оператор' }
  auth.restored = true
  auth.permissions = ['identity_providers:read', 'identity_providers:create', 'ldap:read', 'ldap:create']
  calls = []
  api.defaults.adapter = async config => {
    calls.push(config)
    return { config, status: 200, data: [] }
  }
  document.cookie = 'sso_csrf=locale-test; path=/'
  await router.push('/login')
})
afterEach(() => {
  wrapper?.unmount()
  api.defaults.adapter = originalAdapter
  document.cookie = 'sso_csrf=; path=/; Max-Age=0'
})

async function open(path) {
  await router.push(path)
  wrapper = mount(App, { global: { plugins: [pinia, router, i18n] } })
  await flushPromises()
}

it('показывает русскую форму внешнего OIDC без изменения протокольных значений', async () => {
  await open('/identity-providers')
  await wrapper.findAll('button').find(button => button.text() === 'Новый провайдер').trigger('click')
  const select = wrapper.find('select')
  expect(select.findAll('option').map(option => option.text())).toEqual(['Google', 'GitHub', 'Другой провайдер OpenID Connect'])
  expect(wrapper.html()).toContain('Другой провайдер OpenID Connect')
  await select.setValue('oidc')
  expect(wrapper.text()).toContain('Идентификатор клиента')
  expect(wrapper.text()).toContain('Издатель (issuer)')
  expect(wrapper.text()).toContain('URL ключей (JWKS)')
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  const request = calls.find(call => call.method === 'post')
  expect(JSON.parse(request.data).type).toBe('oidc')
  expect(request.headers['X-CSRF-Token']).toBe('locale-test')
})

it('отправляет LDAP-конфигурацию через действующие router, store и CSRF без удалённого поля', async () => {
  await open('/ldap')
  await wrapper.findAll('button').find(button => button.text() === 'Новый провайдер').trigger('click')
  expect(wrapper.text()).not.toContain('Атрибут отображаемого имени')
  await wrapper.find('form').trigger('submit')
  await flushPromises()
  const request = calls.find(call => call.method === 'post')
  expect(request.url).toBe('/api/v1/ldap/providers')
  expect(JSON.parse(request.data)).not.toHaveProperty('display_name_attribute')
  expect(JSON.parse(request.data)).toHaveProperty('username_attribute')
  expect(request.headers['X-CSRF-Token']).toBe('locale-test')
})
