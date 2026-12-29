<script setup>
import { onMounted, ref } from 'vue'
import api, { apiError } from '../api'

const keys = ref([])
const message = ref('')
const busy = ref(false)
async function load() {
  try {
    const { data } = await api.get('/api/v1/auth/keys')
    keys.value = data
  } catch (e) { message.value = e.response?.status === 403 ? 'Войдите заново с MFA для управления ключами.' : apiError(e) }
}
onMounted(load)
async function add() {
  busy.value = true
  message.value = ''
  try {
    const { data } = await api.post('/api/v1/auth/keys/begin')
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(data.publicKey)
    const key = await navigator.credentials.create({ publicKey })
    await api.post('/api/v1/auth/keys/finish', { credential: key.toJSON() })
    await load()
  } catch (e) { message.value = e.response ? apiError(e) : 'Регистрация отменена или браузер не поддерживает WebAuthn.' }
  finally { busy.value = false }
}
async function remove(key) {
  if (!confirm('Удалить ключ и завершить все сеансы?')) return
  busy.value = true
  try {
    await api.delete('/api/v1/auth/keys/' + key.id)
    window.location.assign('/login')
  } catch (e) { message.value = apiError(e) }
  finally { busy.value = false }
}
</script>
<template>
  <section class="border-top my-3 pt-3">
    <h6>Ключи безопасности FIDO2</h6>
    <p class="small text-muted">Если ключ потерян, войдите с TOTP или кодом восстановления и удалите потерянный ключ. При отключении MFA все ключи удаляются.</p>
    <div v-if="message" class="alert alert-warning">{{ message }}</div>
    <div v-for="key in keys" :key="key.id" class="d-flex align-items-center gap-2 mb-2">
      <span>{{ new Date(key.created_at).toLocaleString() }} · {{ key.id.slice(0,8) }}</span>
      <button class="btn btn-outline-danger btn-sm" :disabled="busy" @click="remove(key)">Удалить</button>
    </div>
    <button class="btn btn-outline-primary btn-sm" :disabled="busy || keys.length >= 10" @click="add">Добавить ключ</button>
  </section>
</template>
