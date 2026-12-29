<script setup>
import { onMounted, ref } from 'vue'
import { useAuthStore } from '../stores/auth'
import api, { apiError } from '../api'
import { useI18n } from 'vue-i18n'

const rolesList = ref([])
const { t } = useI18n()
const auth = useAuthStore()
const permissions = ref([])
const error = ref('')
const creating = ref(false)
const createForm = ref({ code: '', name: '', description: '' })
const editing = ref(null)
const editForm = ref({})
const permsFor = ref(null)
const rolePerms = ref([])

const query = ref('')
const page = ref(0)
const hasNext = ref(false)
const busyList = ref(false)
let term = ''
function search() {
  term = query.value
  page.value = 0
  return load()
}
async function load() {
  busyList.value = true
  const params = { q: term, limit: 51, offset: page.value * 50 }
  try {
    const [r, p] = await Promise.all([api.get('/api/v1/roles', { params }), auth.can('permissions:read') ? api.get('/api/v1/permissions').catch(() => ({data:[]})) : Promise.resolve({data:[]})])
    rolesList.value = r.data.slice(0,50)
    hasNext.value = r.data.length > 50
    permissions.value = p.data
  } catch (e) {
    error.value = apiError(e)
  }
  finally { busyList.value = false }
}
onMounted(load)

async function createRole() {
  error.value = ''
  try {
    await api.post('/api/v1/roles', createForm.value)
    creating.value = false
    createForm.value = { code: '', name: '', description: '' }
    await load()
  } catch (e) {
    error.value = apiError(e)
  }
}

function startEdit(r) {
  editing.value = r.id
  editForm.value = { name: r.name, description: r.description }
}

async function saveEdit(id) {
  error.value = ''
  try {
    await api.put(`/api/v1/roles/${id}`, editForm.value)
    editing.value = null
    await load()
  } catch (e) {
    error.value = apiError(e)
  }
}

async function removeRole(r) {
  if (!confirm(t('roles.confirmDelete', { code: r.code }))) return
  error.value = ''
  try {
    await api.delete(`/api/v1/roles/${r.id}`)
    await load()
  } catch (e) {
    error.value = apiError(e)
  }
}

async function openPerms(r) {
  permsFor.value = permsFor.value === r.id ? null : r.id
  if (permsFor.value) {
    const { data } = await api.get(`/api/v1/roles/${r.id}/permissions`)
    rolePerms.value = (data || []).map((p) => p.id)
  }
}

async function togglePerm(roleId, perm, assigned) {
  error.value = ''
  try {
    if (assigned) {
      await api.delete(`/api/v1/roles/${roleId}/permissions/${perm.id}`)
    } else {
      await api.post(`/api/v1/roles/${roleId}/permissions`, { permission_id: perm.id })
    }
    const { data } = await api.get(`/api/v1/roles/${roleId}/permissions`)
    rolePerms.value = (data || []).map((p) => p.id)
  } catch (e) {
    error.value = apiError(e)
  }
}
</script>

<template>
  <form class="input-group mb-3" @submit.prevent="search">
    <input class="form-control" v-model="query" placeholder="Поиск по коду или названию" aria-label="Поиск" maxlength="256">
    <button class="btn btn-outline-primary" :disabled="busyList">Найти</button>
  </form>
  <div class="d-flex justify-content-between align-items-center mb-3">
    <h3 class="mb-0">{{ $t('roles.title') }}</h3>
    <button class="btn btn-primary btn-sm" v-if="auth.can('roles:create')" @click="creating = !creating">{{ $t('roles.create') }}</button>
  </div>
  <div v-if="error" class="alert alert-danger py-2">{{ error }}</div>

  <form v-if="creating" class="card card-body mb-3" @submit.prevent="createRole">
    <div class="row g-2">
      <div class="col-md-3"><input v-model="createForm.code" class="form-control" :placeholder="$t('common.code')" required /></div>
      <div class="col-md-3"><input v-model="createForm.name" class="form-control" :placeholder="$t('common.name')" required /></div>
      <div class="col-md-5"><input v-model="createForm.description" class="form-control" :placeholder="$t('common.description')" /></div>
      <div class="col-md-1"><button class="btn btn-success w-100">{{ $t('common.save') }}</button></div>
    </div>
  </form>

  <table class="table table-hover align-middle">
    <thead><tr><th>{{ $t('common.code') }}</th><th>{{ $t('common.name') }}</th><th>{{ $t('common.description') }}</th><th class="text-end">{{ $t('common.actions') }}</th></tr></thead>
    <tbody>
      <template v-for="r in rolesList" :key="r.id">
        <tr>
          <template v-if="editing === r.id">
            <td><code>{{ r.code }}</code></td>
            <td><input v-model="editForm.name" class="form-control form-control-sm" /></td>
            <td><input v-model="editForm.description" class="form-control form-control-sm" /></td>
            <td class="text-end">
              <button class="btn btn-success btn-sm me-1" @click="saveEdit(r.id)">{{ $t('common.save') }}</button>
              <button class="btn btn-outline-secondary btn-sm" @click="editing = null">{{ $t('common.cancel') }}</button>
            </td>
          </template>
          <template v-else>
            <td><code>{{ r.code }}</code></td>
            <td>{{ r.name }}</td>
            <td class="text-muted">{{ r.description }}</td>
            <td class="text-end">
              <button class="btn btn-outline-primary btn-sm me-1" v-if="auth.can('permissions:read')" @click="openPerms(r)">{{ $t('roles.permissions') }}</button>
              <button class="btn btn-outline-secondary btn-sm me-1" v-if="auth.can('roles:update')" @click="startEdit(r)">{{ $t('common.edit') }}</button>
              <button
                class="btn btn-outline-danger btn-sm"
                :disabled="r.code === 'admin' || r.code === 'user'"
                v-if="auth.can('roles:delete')" @click="removeRole(r)"
              >
                {{ $t('common.delete') }}
              </button>
            </td>
          </template>
        </tr>
        <tr v-if="permsFor === r.id">
          <td colspan="4" class="bg-light">
            <div class="d-flex flex-wrap gap-3 p-2">
              <div v-for="p in permissions" :key="p.id" class="form-check">
                <input
                  class="form-check-input"
                  type="checkbox"
                  :id="r.id + p.id"
                  :checked="rolePerms.includes(p.id)"
                  :disabled="!auth.can('permissions:assign')" @change="togglePerm(r.id, p, rolePerms.includes(p.id))"
                />
                <label class="form-check-label" :for="r.id + p.id"><code>{{ p.code }}</code><span v-if="p.code === 'policy:require_mfa'"> · Требовать MFA при входе в приложения</span></label>
              </div>
            </div>
          </td>
        </tr>
      </template>
    </tbody>
  </table>
  <nav class="d-flex gap-2 align-items-center" aria-label="Страницы">
    <button class="btn btn-outline-secondary" :disabled="busyList || !page" @click="page--; load()">Назад</button>
    <span>Страница {{ page+1 }}</span>
    <button class="btn btn-outline-secondary" :disabled="busyList || !hasNext" @click="page++; load()">Далее</button>
  </nav>
</template>
