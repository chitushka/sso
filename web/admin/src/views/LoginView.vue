<script setup>
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth'
import api, { apiError } from '../api'
import { useI18n } from 'vue-i18n'

const auth = useAuthStore()
const { t } = useI18n()
const route = useRoute()
const router = useRouter()

const username = ref(new URLSearchParams(String(route.hash || '').slice(1)).get('login_hint') || '')
const password = ref('')
const error = ref('')
const busy = ref(false)
const mfaToken = ref('')
const mfaRequired = ref(route.query.mfa === '1')
const code = ref('')
const providers = ref([])

if (route.query.broker_error) {
  error.value = t('login.externalFailed')
}
onMounted(async () => {
  try {
    const { data } = await api.get('/api/v1/broker/providers')
    providers.value = data
  } catch {
    /* Вход по паролю остаётся доступен. */
  }
})

function brokerURL(p) {
  return `/oauth2/broker/${p.code}/login?continue=${encodeURIComponent(String(route.query.continue || '/'))}`
}

async function finish(data) {
  auth.user = data.user
  await auth.loadPermissions()
  auth.restored = true
  const target = String(route.query.continue || '/')
  // Для внешнего OAuth authorize нужен полный переход, чтобы cookie сессии
  // попал на backend.
  if (target.startsWith('/oauth2/')) {
    window.location.href = target
  } else {
    router.push(target)
  }
}

async function submit() {
  error.value = ''
  busy.value = true
  try {
    const { data } = await api.post('/api/v1/auth/login', { username: username.value, password: password.value })
    if (data.mfa_required) {
      password.value = ''
      mfaToken.value = data.mfa_token
      mfaRequired.value = true
    } else {
      await finish(data)
    }
  } catch (e) {
    error.value = e.response?.status === 429 ? t('login.tooMany') : apiError(e)
  } finally {
    busy.value = false
  }
}

async function useKey() {
  error.value = ''
  busy.value = true
  try {
    const input = { mfa_token: mfaToken.value }
    const { data } = await api.post('/api/v1/auth/key/begin', input, { skipAuthRedirect: true })
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(data.publicKey)
    const key = await navigator.credentials.get({ publicKey })
    const result = await api.post('/api/v1/auth/key/finish', { ...input, credential: key.toJSON() }, { skipAuthRedirect: true })
    await finish(result.data)
  } catch {
    error.value = 'Не удалось подтвердить вход ключом. Повторите попытку или введите код.'
  } finally { busy.value = false }
}

async function submitCode() {
  error.value = ''
  busy.value = true
  try {
    const { data } = await api.post('/api/v1/auth/mfa/verify', { mfa_token: mfaToken.value, code: code.value }, { skipAuthRedirect: true })
    await finish(data)
  } catch (e) {
    if (e.response?.status === 429) {
      error.value = t('login.tooMany')
    } else if (e.response?.data?.error === 'mfa_context_expired') {
      error.value = t('login.expired')
      mfaToken.value = ''
      mfaRequired.value = false
      router.replace({ path: '/login', query: { continue: route.query.continue } })
      password.value = ''
      code.value = ''
    } else if (e.response?.data?.error === 'invalid_mfa_code') {
      error.value = t('login.invalidCode')
    } else {
      error.value = apiError(e)
    }
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="row justify-content-center mt-5">
    <div class="col-md-4">
      <div class="card shadow-sm">
        <div class="card-body">
          <h4 class="card-title mb-3 text-center">{{ $t('login.title') }}</h4>
          <p v-if="route.query.reauth === '1'" class="alert alert-info">Для критического действия войдите заново и повторите действие.</p>
          <div v-if="error" class="alert alert-danger py-2">{{ error }}</div>

          <form v-if="!mfaRequired" @submit.prevent="submit">
            <div class="mb-3">
              <label class="form-label">{{ $t('common.username') }}</label>
              <input v-model="username" class="form-control" autocomplete="username" required autofocus />
            </div>
            <div class="mb-3">
              <label class="form-label">{{ $t('common.password') }}</label>
              <input v-model="password" type="password" class="form-control" autocomplete="current-password" required />
            </div>
            <button class="btn btn-primary w-100" :disabled="busy">{{ busy ? $t('login.signingIn') : $t('login.signIn') }}</button>
            <div class="text-center mt-3">
              <router-link to="/forgot-password" class="small">{{ $t('login.forgot') }}</router-link>
            </div>
            <template v-if="providers.length">
              <hr />
              <a v-for="p in providers" :key="p.code" class="btn btn-outline-secondary w-100 mb-2" :href="brokerURL(p)">
                {{ $t('login.continueWith', { provider: p.name }) }}
              </a>
            </template>
          </form>

          <form v-else @submit.prevent="submitCode">
            <button type="button" class="btn btn-outline-primary w-100 mb-3" :disabled="busy" @click="useKey">Войти с ключом FIDO2</button>
            <p class="text-muted small">{{ $t('login.mfaHelp') }}</p>
            <div class="mb-3">
              <input v-model="code" class="form-control text-center" placeholder="123456" autocomplete="one-time-code" required autofocus />
            </div>
            <button class="btn btn-primary w-100" :disabled="busy">{{ $t('login.verify') }}</button>
            <button type="button" class="btn btn-link w-100 mt-1" @click="mfaRequired = false; mfaToken = ''; code = ''">{{ $t('login.back') }}</button>
          </form>
        </div>
      </div>
    </div>
  </div>
</template>
