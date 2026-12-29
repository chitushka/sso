<script setup>
import { onMounted, ref } from 'vue'
import api, { apiError } from '../api'

const events = ref([])
const error = ref('')
const filters = ref({ action: '', from: '', to: '', limit: 50 })

const cursors = ['']
const page = ref(0)
const more = ref(false)
const busy = ref(false)
let applied = { ...filters.value }
function search() {
  applied = { ...filters.value }
  page.value = 0
  return load()
}
async function load() {
  busy.value = true
  error.value = ''
  const params = { limit: Number(applied.limit)+1, cursor: cursors[page.value] }
  if (applied.action) params.action = applied.action
  if (applied.from) params.from = new Date(applied.from).toISOString()
  if (applied.to) params.to = new Date(applied.to).toISOString()
  try {
    const { data } = await api.get('/api/v1/audit', { params })
    events.value = data.slice(0,applied.limit)
    more.value = data.length > applied.limit
    const last = events.value.at(-1)
    if (last) cursors[page.value+1] = last.created_at + ',' + last.id
  } catch (e) {
    error.value = apiError(e)
  }
  finally { busy.value = false }
}
onMounted(load)
</script>

<template>
  <h3 class="mb-3">{{ $t('audit.title') }}</h3>
  <div v-if="error" class="alert alert-danger py-2">{{ error }}</div>

  <form class="row g-2 mb-3" @submit.prevent="search">
    <div class="col-md-3"><input v-model="filters.action" class="form-control" :placeholder="$t('audit.actionHint')" /></div>
    <div class="col-md-3"><input v-model="filters.from" type="datetime-local" class="form-control" /></div>
    <div class="col-md-3"><input v-model="filters.to" type="datetime-local" class="form-control" /></div>
    <div class="col-md-1">
      <select v-model.number="filters.limit" class="form-select">
        <option :value="50">50</option>
        <option :value="100">100</option>
        <option :value="200">200</option>
      </select>
    </div>
    <div class="col-md-2"><button class="btn btn-primary w-100">{{ $t('common.filter') }}</button></div>
  </form>

  <table class="table table-sm table-hover align-middle">
    <thead><tr><th>{{ $t('audit.time') }}</th><th>{{ $t('audit.action') }}</th><th>{{ $t('audit.target') }}</th><th>{{ $t('audit.actor') }}</th><th>IP</th></tr></thead>
    <tbody>
      <tr v-for="e in events" :key="e.id">
        <td class="text-muted small">{{ new Date(e.created_at).toLocaleString() }}</td>
        <td><span class="badge bg-light text-dark">{{ e.action }}</span></td>
        <td class="small">{{ e.target_type }}<span v-if="e.target_id" class="text-muted"> / {{ e.target_id }}</span></td>
        <td class="small text-muted">{{ e.actor_user_id || '—' }}</td>
        <td class="small text-muted">{{ e.ip }}</td>
      </tr>
    </tbody>
  </table>
  <p v-if="!events.length" class="text-muted">{{ $t('audit.empty') }}</p>
  <div class="d-flex gap-2 align-items-center">
    <button class="btn btn-outline-secondary" :disabled="!page || busy" @click="page--; load()">Назад</button>
    <span>Страница {{ page+1 }}</span>
    <button class="btn btn-outline-secondary" :disabled="!more || busy" @click="page++; load()">Далее</button>
  </div>
</template>
