const csrf = document.querySelector('meta[name="csrf-token"]').content;
const statusBox = document.querySelector('#status');
const assignmentForm = document.querySelector('#attribute-assignment');
const policyForm = document.querySelector('#policy-form');
const accountPanel = document.querySelector('[data-panel="principals"]');
const accountSearch = document.querySelector('#account-search');
const accountPrevious = document.querySelector('#account-previous');
const accountNext = document.querySelector('#account-next');
const accountStatus = document.querySelector('#account-page-status');
let dashboard;
let accountPage = 1;
let accountQuery = '';
let accountRequest;
let accountResults;

const actions = {
  bootstrap_platform_admin: '初始化平台管理员', register_application: '登记应用',
  publish_manifest: '登记权限', register_principal: '登记主体', link_identity: '关联身份',
  set_principal_enabled: '更改账号状态', set_scope: '更新资源范围',
  put_query_client: '登记鉴权客户端', put_attribute: '定义属性', put_subject_attribute: '分配主体属性',
  put_policy: '保存授权规则', set_policy_enabled: '更新授权规则状态', admin_denied: '管理操作被拒绝',
};
const sourceNames = {subject: '主体', resource: '资源'};
const typeNames = {string: '字符串', boolean: '布尔值', number: '数值', string_set: '字符串集合'};
const dateFormat = new Intl.DateTimeFormat('zh-CN', {dateStyle: 'medium', timeStyle: 'short'});

function showStatus(message, error = false) {
  statusBox.textContent = message;
  statusBox.classList.toggle('error', error);
  statusBox.hidden = !message;
}

function showPanel() {
  const links = [...document.querySelectorAll('[data-view]')];
  const requested = window.location.hash.slice(1);
  const active = links.some(link => link.dataset.view === requested) ? requested : 'overview';
  for (const link of links) {
    if (link.dataset.view === active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  for (const panel of document.querySelectorAll('[data-panel]')) panel.hidden = panel.dataset.panel !== active;
  if (active === 'principals') refreshAccounts();
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function table(id, columns, rows, emptyMessage) {
  const container = document.getElementById(id);
  if (!rows.length) {
    container.replaceChildren(element('p', emptyMessage, 'empty'));
    return;
  }
  const grid = element('table');
  const headings = grid.createTHead().insertRow();
  for (const title of columns) {
    const heading = element('th', title);
    heading.scope = 'col';
    headings.append(heading);
  }
  const body = grid.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    for (const value of values) {
      const cell = row.insertCell();
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value ?? '—';
    }
  }
  container.replaceChildren(grid);
}

function setOptions(select, values) {
  const previous = select.value;
  select.replaceChildren(new Option('请选择', ''), ...values.map(([value, name]) => new Option(name, value)));
  if (values.some(([value]) => value === previous)) select.value = previous;
}

function contextOptions() {
  if (!dashboard) return;
  const appForAssignment = assignmentForm.elements.appId.value;
  const appForPolicy = policyForm.elements.appId.value;
  setOptions(assignmentForm.elements.key, dashboard.attributes.filter(row => row.app_id === appForAssignment && row.source === 'subject').map(row => [row.key, row.key]));
  setOptions(policyForm.elements.permission, dashboard.permissions.filter(row => row.app_id === appForPolicy).map(row => [row.key, row.key]));
}

function details(value) {
  const container = element('details');
  container.append(element('summary', '详情'), element('pre', JSON.stringify(value, null, 2), 'audit-details'));
  return container;
}

function actionButton(label, handler) {
  const button = element('button', label, 'text-button');
  button.type = 'button';
  button.addEventListener('click', async () => {
    button.disabled = true;
    try { await handler(); } catch (error) { showStatus(error.message, true); }
    finally { button.disabled = false; }
  });
  return button;
}

function render(data) {
  dashboard = data;
  const status = value => value ? '已启用' : '已停用';
  const names = new Map(data.principals.map(row => [row.id, principalName(row)]));
  const auditRow = row => [dateFormat.format(new Date(row.occurred_at)), actions[row.action] || row.action, row.actor_subject, details(row.details)];
  for (const metric of document.querySelectorAll('[data-count]')) metric.textContent = data.counts[metric.dataset.count];
  table('recent-audit', ['时间', '操作', '操作者', '详情'], data.audit.slice(0, 5).map(auditRow), '暂无管理操作。');
  table('audit-table', ['时间', '操作', '操作者', '详情'], data.audit.map(auditRow), '暂无管理操作。');
  table('application-table', ['应用', '标识', '清单版本'], data.applications.map(row => [row.name, row.id, row.version]), '尚未登记应用。');
  table('clients-table', ['应用', '客户端 ID', '状态', '授权模式'], data.query_clients.map(row => [row.app_id, row.client_id, status(row.enabled), row.uses_abac ? 'ABAC' : '旧版兼容']), '尚未登记鉴权客户端。');
  table('permission-table', ['应用', '权限键', '资源类型'], data.permissions.map(row => [row.app_id, row.key, row.target_types.join('、')]), '尚未登记权限。');
  table('attributes-table', ['应用', '来源', '属性键', '值类型'], data.attributes.map(row => [row.app_id, sourceNames[row.source], row.key, typeNames[row.value_type]]), '尚未定义属性。');
  table('assignments-table', ['应用', '主体', '属性键', '值'], data.assignments.map(row => [row.app_id, names.get(row.principal_id) || row.principal_id, row.key, JSON.stringify(row.value)]), '尚未分配主体属性。');
  table('policies-table', ['应用', '规则键', '权限键', '条件', '状态', '操作'], data.policies.map(row => [
    row.app_id, row.key, row.permission, details(row.conditions), status(row.enabled),
    policyActions(row),
  ]), '尚未配置授权规则。');
  for (const select of document.querySelectorAll('select[data-options]')) {
    const source = select.dataset.options;
    setOptions(select, data[source].map(row => [row.id, source === 'principals' ? principalName(row) : `${row.name} · ${row.id}`]));
  }
  contextOptions();
}

function principalName(row) {
  return row.name || row.subject || row.id;
}

async function readAccounts(replace = false) {
  if (accountRequest && !replace) return;
  accountRequest?.abort();
  const request = new AbortController();
  accountRequest = request;
  const query = new URLSearchParams({page: accountPage, q: accountQuery});
  try {
    const response = await fetch(`/admin/accounts?${query}`, {cache: 'no-store', signal: request.signal});
    if (request.signal.aborted) return;
    if (!response.ok) throw new Error(response.status === 401 || response.status === 403 ? '会话已失效，请重新登录。' : '暂时无法读取账号列表。');
    const data = await response.json();
    if (request.signal.aborted) return;
    const lastPage = Math.max(1, Math.ceil(data.total / 25));
    if (accountPage > lastPage) {
      accountPage = lastPage;
      return readAccounts(true);
    }
    const results = JSON.stringify(data.accounts);
    if (results !== accountResults) {
      accountResults = results;
      table('principal-table', ['账号', 'IAM 主体 ID', '类型', '状态', '注册时间', '操作'], data.accounts.map(row => [
        principalName(row), row.id, row.platform_admin ? '平台管理员' : row.kind === 'user' ? '用户' : '服务账号',
        row.enabled ? '已启用' : '已停用', row.created_at ? dateFormat.format(new Date(row.created_at)) : '—',
        actionButton(row.enabled ? '停用' : '启用', async () => {
          if (row.enabled && !window.confirm('停用此主体并结束其 Maggot IAM 网页会话？')) return;
          await submit({operation: 'set_principal_enabled', principalId: row.id, enabled: !row.enabled});
        }),
      ]), '没有找到符合条件的账号。');
    }
    const summary = `共 ${data.total} 个账号 · 第 ${accountPage} / ${lastPage} 页`;
    if (accountStatus.textContent !== summary) accountStatus.textContent = summary;
    accountPrevious.disabled = accountPage <= 1;
    accountNext.disabled = accountPage >= lastPage;
  } catch (error) {
    if (!request.signal.aborted) accountStatus.textContent = error.message;
  } finally {
    if (accountRequest === request) accountRequest = undefined;
  }
}

function refreshAccounts() {
  if (!document.hidden && !accountPanel.hidden) readAccounts();
}

function policyActions(row) {
  const controls = element('div', undefined, 'record-actions');
  const edit = actionButton('编辑', () => {
    policyForm.elements.appId.value = row.app_id;
    contextOptions();
    policyForm.elements.permission.value = row.permission;
    policyForm.elements.key.value = row.key;
    policyForm.elements.conditions.value = JSON.stringify(row.conditions, null, 2);
    policyForm.elements.enabled.checked = row.enabled;
    policyForm.elements.conditions.focus();
  });
  const toggle = actionButton(row.enabled ? '停用' : '启用', () => submit({operation: 'set_policy_enabled', appId: row.app_id, key: row.key, enabled: !row.enabled}));
  controls.append(edit, toggle);
  return controls;
}

async function readDashboard() {
  const response = await fetch('/admin/data', {cache: 'no-store'});
  if (!response.ok) throw new Error(response.status === 401 || response.status === 403 ? '管理会话已失效，请重新登录。' : '暂时无法读取管理数据。');
  render(await response.json());
}

async function submit(payload) {
  showStatus('正在保存…');
  const response = await fetch('/admin/commands', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf}, body: JSON.stringify(payload)});
  if (!response.ok) {
    const issue = await response.json().catch(() => ({}));
    throw new Error(response.status === 401 || response.status === 403 ? '权限不足或会话已失效。' : `保存失败。${issue.message ? ' ' + issue.message : ''}`);
  }
  if (!accountPanel.hidden) await readAccounts(true);
  try { await readDashboard(); showStatus('操作已保存。'); }
  catch (error) { showStatus(`操作已保存。${error.message}`, true); }
}

function parseJson(value) {
  try { return JSON.parse(value); } catch { throw new Error('请输入有效的 JSON。'); }
}

function formPayload(form) {
  const fields = Object.fromEntries(new FormData(form));
  const operation = form.dataset.command;
  for (const [key, value] of Object.entries(fields)) fields[key] = value.trim();
  for (const input of form.querySelectorAll('input[type="checkbox"]')) fields[input.name] = input.checked;
  if (operation === 'publish_manifest') {
    const app = dashboard?.applications.find(row => row.id === fields.appId);
    if (!app) throw new Error('请选择已登记的应用。');
    const targetTypes = [...new Set(fields.targetTypes.split(/[,，]/).map(value => value.trim()).filter(Boolean))];
    return {operation, appId: app.id, version: app.version + 1, scopeTypes: targetTypes.filter(type => type !== 'application'), permissions: [{key: fields.permission, targetTypes}]};
  }
  if (operation === 'put_subject_attribute') fields.value = parseJson(fields.value);
  if (operation === 'put_policy') fields.conditions = parseJson(fields.conditions);
  return {operation, ...fields};
}

for (const form of document.querySelectorAll('form[data-command]')) {
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const button = event.submitter || form.querySelector('button[type="submit"]');
    button.disabled = true;
    try { await submit(formPayload(form)); }
    catch (error) { showStatus(error.message, true); }
    finally { button.disabled = false; }
  });
}
assignmentForm.elements.appId.addEventListener('change', contextOptions);
policyForm.elements.appId.addEventListener('change', contextOptions);
window.addEventListener('hashchange', showPanel);
document.addEventListener('visibilitychange', refreshAccounts);
window.setInterval(refreshAccounts, 15000);
accountSearch.addEventListener('submit', event => {
  event.preventDefault();
  accountQuery = accountSearch.elements.q.value.trim();
  accountPage = 1;
  readAccounts(true);
});
document.querySelector('#account-refresh').addEventListener('click', () => readAccounts(true));
accountPrevious.addEventListener('click', () => { accountPage--; readAccounts(true); });
accountNext.addEventListener('click', () => { accountPage++; readAccounts(true); });
showPanel();
readDashboard().catch(error => showStatus(error.message, true));
