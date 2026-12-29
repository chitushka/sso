<script setup>
import { onMounted, ref } from 'vue'
import { useAuthStore } from '../stores/auth'
import api, { apiError } from '../api'
import { useI18n } from 'vue-i18n'

const auth = useAuthStore()
const users = ref([])
const loading = ref(false)
const listFailed = ref(false)
const page = ref(0)
const pageSize = 50
const hasNext = ref(false)
const auxiliaryError = ref('')
const { t } = useI18n()
const roles = ref([])
const groups = ref([])
const error = ref('')
const creating = ref(false)
const createForm = ref({ username: '', email: '', password: '', status: 'active', first_name: '', last_name: '' })
const editing = ref(null) // ID редактируемого пользователя.
const editForm = ref({})
const rolesFor = ref(null) // ID пользователя с открытой панелью ролей.
const userRoles = ref([])
const groupsFor = ref(null)
const userGroups = ref([])
const rolesLoading = ref(false)
const groupsLoading = ref(false)

const filters = ref({ q: '', status: '', source: '', role: '', group: '' })
const cursors = ['']
const selected = ref([])
const grants = ref([])
const inspecting = ref('')
const working = ref(false)
let applied = {}
function search() {
  page.value = 0
  applied = Object.fromEntries(Object.entries(filters.value).filter(([,v]) => v))
  return load()
}
async function inspect(u) {
  inspecting.value = u.username
  grants.value = []
  try {
    const {data} = await api.get(`/api/v1/directory/${u.id}/effective`)
    if (inspecting.value === u.username) grants.value = data
  } catch (e) { error.value = apiError(e); inspecting.value = '' }
}
async function apply(op) {
  const title = { block: 'Заблокировать активные локальные записи', revoke: 'Завершить все сеансы', export: 'Выгрузить JSON' }[op]
  if (!confirm(`${title}? Выбрано записей: ${selected.value.length}`)) return
  working.value = true
  try {
    const {data} = await api.post('/api/v1/directory/' + op, { ids: selected.value })
    if (op === 'export') {
      const link = document.createElement('a')
      link.href = URL.createObjectURL(new Blob([JSON.stringify(data,null,2)], {type:'application/json'}))
      link.download = 'users.json'
      link.click()
      setTimeout(() => URL.revokeObjectURL(link.href), 1000)
    } else await load()
  } catch (e) { error.value = apiError(e) }
  finally { working.value = false }
}
async function load() {
  selected.value = []
  inspecting.value = ''
  loading.value=true; listFailed.value=false; error.value=''; auxiliaryError.value=''
  try {
    const params = new URLSearchParams({limit: pageSize+1, ...applied})
    if (page.value) params.set('cursor',cursors[page.value])
    const {data}=await api.get('/api/v1/users?' + params)
    const last = data[pageSize-1]
    if (last) cursors[page.value+1] = last.created_at + ',' + last.id
    users.value=data.slice(0,pageSize);hasNext.value=data.length>pageSize
  } catch(e) { listFailed.value=true;users.value=[];hasNext.value=false;error.value=apiError(e) }
  finally { loading.value=false }
  const additional=await Promise.allSettled([
    auth.can('roles:read') ? api.get('/api/v1/roles') : Promise.resolve({data:[]}),
    auth.can('groups:read') ? api.get('/api/v1/groups') : Promise.resolve({data:[]})
  ])
  roles.value=additional[0].status==='fulfilled' ? additional[0].value.data : []
  groups.value=additional[1].status==='fulfilled' ? additional[1].value.data : []
  if(additional.some(r=>r.status==='rejected')) auxiliaryError.value='Не удалось загрузить дополнительные роли или группы.'
}
async function turnPage(delta) {page.value+=delta; await load()}
onMounted(load)

async function openGroups(u) {
  groupsFor.value = groupsFor.value === u.id ? null : u.id
  if (groupsFor.value) {
    userGroups.value = []
    groupsLoading.value = true
    try {
      const { data } = await api.get(`/api/v1/users/${u.id}/groups`)
      if (groupsFor.value === u.id) userGroups.value = (data || []).map((g) => g.id)
    } catch (e) {
      if (groupsFor.value === u.id) { groupsFor.value = null; error.value = apiError(e) }
    } finally {
      if (groupsFor.value === u.id || groupsFor.value === null) groupsLoading.value = false
    }
  }
}

async function toggleGroup(userId, group, assigned) {
  error.value = ''
  try {
    if (assigned) {
      await api.delete(`/api/v1/users/${userId}/groups/${group.id}`)
    } else {
      await api.post(`/api/v1/users/${userId}/groups`, { group_id: group.id })
    }
    const { data } = await api.get(`/api/v1/users/${userId}/groups`)
    userGroups.value = (data || []).map((g) => g.id)
  } catch (e) {
    error.value = apiError(e)
  }
}

async function createUser() {
  error.value = ''
  try {
    await api.post('/api/v1/users', createForm.value)
    creating.value = false
    createForm.value = { username: '', email: '', password: '', status: 'active', first_name: '', last_name: '' }
    await load()
  } catch (e) {
    error.value = apiError(e)
  }
}

function startEdit(u) {
  editing.value = u.id
  editForm.value = { username: u.username, email: u.email, status: u.status, first_name: u.first_name, last_name: u.last_name, attributes: u.attributes }
}

async function saveEdit(id) {
  error.value = ''
  try {
    await api.put(`/api/v1/users/${id}`, editForm.value)
    editing.value = null
    await load()
  } catch (e) {
    error.value = apiError(e)
  }
}

async function removeUser(u) {
  if (!confirm(t('users.confirmDelete', { name: u.username }))) return
  error.value = ''
  try {
    await api.delete(`/api/v1/users/${u.id}`)
    await load()
  } catch (e) {
    error.value = apiError(e)
  }
}

async function openRoles(u) {
  rolesFor.value = rolesFor.value === u.id ? null : u.id
  if (rolesFor.value) {
    userRoles.value = []
    rolesLoading.value = true
    try {
      const { data } = await api.get(`/api/v1/users/${u.id}/roles`)
      if (rolesFor.value === u.id) userRoles.value = (data || []).map((r) => r.id)
    } catch (e) {
      if (rolesFor.value === u.id) { rolesFor.value = null; error.value = apiError(e) }
    } finally {
      if (rolesFor.value === u.id || rolesFor.value === null) rolesLoading.value = false
    }
  }
}

async function toggleRole(userId, role, assigned) {
  error.value = ''
  try {
    if (assigned) {
      await api.delete(`/api/v1/users/${userId}/roles/${role.id}`)
    } else {
      await api.post(`/api/v1/users/${userId}/roles`, { role_id: role.id })
    }
    const { data } = await api.get(`/api/v1/users/${userId}/roles`)
    userRoles.value = (data || []).map((r) => r.id)
  } catch (e) {
    error.value = apiError(e)
  }
}
</script>

<template>
  <div class="d-flex justify-content-between align-items-center mb-3">
    <h3 class="mb-0">{{ $t('users.title') }}</h3>
    <button v-if="auth.can('users:create')" class="btn btn-primary btn-sm" @click="creating = !creating">{{ $t('users.create') }}</button>
  </div>
  <div v-if="error" class="alert alert-danger py-2">{{ error }}</div>

  <form class="d-flex gap-2 flex-wrap mb-3" @submit.prevent="search">
    <input v-model="filters.q" class="form-control flex-grow-1 w-auto" placeholder="Логин или почта" maxlength="256" aria-label="Логин или почта">
    <select v-model="filters.status" class="form-select w-auto" aria-label="Статус">
      <option value="">Все статусы</option><option value="active">Активные</option><option value="pending">Ожидают активации</option><option value="blocked">Заблокированные</option><option value="deleted">Удалённые</option>
    </select>
    <select v-model="filters.source" class="form-select w-auto" aria-label="Источник">
      <option value="">Все источники</option><option value="local">Локальные</option><option value="ldap">LDAP</option><option value="federated">Внешние</option>
    </select>
    <select v-if="auth.can('roles:read')" v-model="filters.role" class="form-select w-auto" aria-label="Роль">
      <option value="">Все роли</option><option v-for="r in roles" :key="r.id" :value="r.id">{{ r.name || r.code }}</option>
    </select>
    <select v-if="auth.can('groups:read')" v-model="filters.group" class="form-select w-auto" aria-label="Группа">
      <option value="">Все группы</option><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name || g.code }}</option>
    </select>
    <button class="btn btn-primary" :disabled="loading">Найти</button>
  </form>
  <div v-if="selected.length" class="d-flex gap-2 align-items-center mb-3">
    Выбрано {{ selected.length }}
    <template v-if="auth.can('users:bulk') && auth.can('users:update')">
      <button :disabled="working" class="btn btn-outline-danger btn-sm" @click="apply('block')">Заблокировать</button>
      <button :disabled="working" class="btn btn-outline-warning btn-sm" @click="apply('revoke')">Завершить сеансы</button>
    </template>
    <button v-if="auth.can('users:export')" class="btn btn-outline-primary btn-sm" :disabled="working" @click="apply('export')">Экспорт JSON</button>
  </div>
  <section v-if="inspecting" class="card card-body mb-3">
    <button class="btn-close align-self-end" aria-label="Закрыть" @click="inspecting=''"></button>
    <h5>Назначенные права · {{ inspecting }}</h5>
    <p class="small">Для доступа к панели требуются активная запись и подтверждённая MFA.</p>
    <div v-for="(g,i) in grants" :key="i"><code>{{ g.permission }}</code> · {{ g.role }} · {{ g.group ? g.group + (g.source === 'ldap' ? ' (LDAP)' : ' (вручную)') : 'напрямую' }}</div>
    <span v-if="!grants.length">Нет назначений</span>
  </section>
  <form v-if="creating" class="card card-body mb-3" @submit.prevent="createUser">
    <div class="row g-2">
      <div class="col-md-3"><input v-model="createForm.username" class="form-control" :placeholder="$t('common.username')" required /></div>
      <div class="col-md-3"><input v-model="createForm.email" type="email" class="form-control" :placeholder="$t('common.email')" required /></div>
      <div class="col-md-3"><input v-model="createForm.password" type="password" class="form-control" :placeholder="$t('users.passwordHint')" minlength="12" maxlength="128" required /></div>
      <div class="col-md-2">
        <select v-model="createForm.status" class="form-select">
          <option>active</option>
          <option>blocked</option>
          <option>pending</option>
        </select>
      </div>
      <div class="col-md-1"><button class="btn btn-success w-100">{{ $t('common.save') }}</button></div>
      <div class="col-md-3"><input v-model="createForm.first_name" class="form-control" :placeholder="$t('common.firstName')" /></div>
      <div class="col-md-3"><input v-model="createForm.last_name" class="form-control" :placeholder="$t('common.lastName')" /></div>
    </div>
  </form>

  <div v-if="auxiliaryError" class="alert alert-warning py-2">{{ auxiliaryError }}</div>
  <p v-if="loading" role="status">Загрузка пользователей…</p>
  <p v-else-if="!listFailed && !users.length">Пользователи не найдены.</p>
  <table v-if="!loading && !listFailed" class="table table-hover align-middle">
    <thead>
      <tr><th>{{ $t('common.username') }}</th><th>{{ $t('common.email') }}</th><th>{{ $t('common.status') }}</th><th>{{ $t('common.source') }}</th><th>{{ $t('users.lastLogin') }}</th><th class="text-end">{{ $t('common.actions') }}</th></tr>
    </thead>
    <tbody>
      <template v-for="u in users" :key="u.id">
        <tr>
          <template v-if="editing === u.id">
            <td><input v-model="editForm.username" class="form-control form-control-sm" /></td>
            <td><input v-model="editForm.email" class="form-control form-control-sm" /></td>
            <td>
              <select v-model="editForm.status" class="form-select form-select-sm">
                <option>active</option><option>blocked</option><option>pending</option><option>deleted</option>
              </select>
            </td>
            <td>{{ u.source }}</td>
            <td></td>
            <td class="text-end">
              <button class="btn btn-success btn-sm me-1" @click="saveEdit(u.id)">{{ $t('common.save') }}</button>
              <button class="btn btn-outline-secondary btn-sm" @click="editing = null">{{ $t('common.cancel') }}</button>
            </td>
          </template>
          <template v-else>
            <td><input v-if="auth.can('users:export') || (auth.can('users:bulk') && auth.can('users:update'))" type="checkbox" class="form-check-input me-2" :aria-label="'Выбрать ' + u.username" v-model="selected" :value="u.id" :disabled="working || u.status==='deleted'">{{ u.username }}</td>
            <td>{{ u.email }}</td>
            <td><span class="badge" :class="u.status === 'active' ? 'bg-success' : 'bg-secondary'">{{ u.status }}</span></td>
            <td>{{ u.source }}</td>
            <td class="text-muted small">{{ u.last_login_at ? new Date(u.last_login_at).toLocaleString() : '—' }}</td>
            <td class="text-end">
              <button v-if="auth.can('users:effective')" class="btn btn-outline-primary btn-sm me-1" @click="inspect(u)">Права</button>
              <button class="btn btn-outline-primary btn-sm me-1" v-if="auth.can('roles:read')" @click="openRoles(u)">{{ $t('users.roles') }}</button>
              <button class="btn btn-outline-primary btn-sm me-1" v-if="auth.can('groups:read')" @click="openGroups(u)">{{ $t('users.groups') }}</button>
              <button class="btn btn-outline-secondary btn-sm me-1" v-if="auth.can('users:update')" @click="startEdit(u)">{{ $t('common.edit') }}</button>
              <button class="btn btn-outline-danger btn-sm" v-if="auth.can('users:delete')" @click="removeUser(u)">{{ $t('common.delete') }}</button>
            </td>
          </template>
        </tr>
        <tr v-if="rolesFor === u.id">
          <td colspan="6" class="bg-light">
            <div class="d-flex flex-wrap gap-3 p-2">
              <div v-for="r in roles" :key="r.id" class="form-check">
                <input
                  class="form-check-input"
                  :disabled="rolesLoading || !auth.can('roles:assign')"
                  type="checkbox"
                  :id="u.id + r.id"
                  :checked="userRoles.includes(r.id)"
                  @change="toggleRole(u.id, r, userRoles.includes(r.id))"
                />
                <label class="form-check-label" :for="u.id + r.id">{{ r.code }}</label>
              </div>
            </div>
          </td>
        </tr>
        <tr v-if="groupsFor === u.id">
          <td colspan="6" class="bg-light">
            <div class="d-flex flex-wrap gap-3 p-2">
              <span v-if="!groups.length" class="text-muted small">{{ $t('users.noGroups') }}</span>
              <div v-for="g in groups" :key="g.id" class="form-check">
                <input
                  class="form-check-input"
                  :disabled="groupsLoading || !auth.can('groups:assign')"
                  type="checkbox"
                  :id="u.id + g.id"
                  :checked="userGroups.includes(g.id)"
                  @change="toggleGroup(u.id, g, userGroups.includes(g.id))"
                />
                <label class="form-check-label" :for="u.id + g.id">{{ g.code }}</label>
              </div>
            </div>
          </td>
        </tr>
      </template>
    </tbody>
  </table>
  <div class="d-flex gap-2 align-items-center mt-3" aria-label="Страницы пользователей">
    <button class="btn btn-outline-secondary" :disabled="loading || page===0" @click="turnPage(-1)">Назад</button>
    <span>Страница {{ page+1 }}</span>
    <button class="btn btn-outline-secondary" :disabled="loading || !hasNext" @click="turnPage(1)">Далее</button>
  </div>
</template>
