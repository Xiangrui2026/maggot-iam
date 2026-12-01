const csrf = document.querySelector('meta[name="csrf-token"]').content;
const statusBox = document.querySelector('#status');
const grantForm = document.querySelector('#grant-form');
const pendingGrants = new WeakMap();
let dashboard;

const actions = {
  bootstrap_platform_admin: '初始化平台管理员', register_application: '登记应用',
  publish_manifest: '发布权限清单', set_application_maintainer: '分配应用维护者',
  put_organization: '保存组织', set_organization_application: '分配应用',
  register_principal: '登记主体', link_identity: '关联身份', set_principal_enabled: '更改账号状态',
  set_member: '更新组织成员', set_scope: '更新资源范围', publish_role: '发布角色版本',
  instantiate_role: '创建模板角色', set_delegation: '更新管理委派', put_binding: '发放角色',
  revoke_binding: '撤销授权', put_query_client: '登记鉴权客户端', admin_denied: '管理操作被拒绝',
};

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

function formatDate(value) {
  return value ? new Intl.DateTimeFormat('zh-CN', {dateStyle: 'medium', timeStyle: 'short'}).format(new Date(value)) : '—';
}

function setOptions(select, values) {
  const previous = select.value;
  select.replaceChildren(new Option('请选择', ''), ...values.map(([value, name]) => new Option(name, value)));
  if (values.some(([value]) => value === previous)) select.value = previous;
}

function grantOptions() {
  if (!dashboard) return;
  const {orgId, appId, role, scope} = grantForm.elements;
  const inContext = row => row.org_id === orgId.value && row.app_id === appId.value;
  setOptions(role, dashboard.roles.filter(inContext).map(row => [JSON.stringify({key: row.key, version: row.version}), `${row.name} · v${row.version}`]));
  setOptions(scope, dashboard.scopes.filter(inContext).map(row => [
    JSON.stringify(row.kind === 'organization' ? {type: row.kind} : {type: row.kind, id: row.ref}),
    row.kind === 'organization' ? '整个组织' : `${row.kind} · ${row.ref}`,
  ]));
}

function details(value) {
  const container = element('details');
  container.append(element('summary', '详情'), element('pre', JSON.stringify(value, null, 2), 'audit-details'));
  return container;
}

function actionButton(label, handler) {
  const button = element('button', label, 'text-button danger');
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
  const enabled = value => value ? '已启用' : '已停用';
  const principalName = principal => principal?.name || principal?.subject || principal?.id;
  const names = new Map(data.principals.map(principal => [principal.id, principalName(principal)]));
  const auditRow = row => [formatDate(row.occurred_at), actions[row.action] || row.action, row.actor_subject, details(row.details)];
  for (const metric of document.querySelectorAll('[data-count]')) metric.textContent = data.counts[metric.dataset.count];
  table('recent-audit', ['时间', '操作', '操作者', '详情'], data.audit.slice(0, 5).map(auditRow), '暂无管理操作。');
  table('audit-table', ['时间', '操作', '操作者', '详情'], data.audit.map(auditRow), '暂无管理操作。');
  table('application-table', ['应用', '标识', '清单版本'], data.applications.map(row => [row.name, row.id, row.version]), '尚未登记应用。');
  table('organization-table', ['组织', '标识', '状态'], data.organizations.map(row => [row.name, row.id, enabled(row.enabled)]), '尚未添加组织。');
  table('enrollment-table', ['组织', '应用', '状态'], data.enrollments.map(row => [row.org_id, row.app_id, enabled(row.enabled)]), '尚未分配应用。');
  table('membership-table', ['组织', '主体', '状态'], data.memberships.map(row => [row.org_id, names.get(row.principal_id) || row.principal_id, enabled(row.enabled)]), '尚未添加组织成员。');
  table('principal-table', ['名称', 'IAM 主体 ID', '类型', '状态', '操作'], data.principals.map(row => [
    principalName(row), row.id, row.kind === 'user' ? '用户' : '服务账号', enabled(row.enabled),
    actionButton(row.enabled ? '停用' : '启用', async () => {
      if (row.enabled && !window.confirm('停用此主体并结束其 Maggot IAM 网页会话？')) return;
      await submit({operation: 'set_principal_enabled', principalId: row.id, enabled: !row.enabled});
    }),
  ]), '用户首次登录后会出现在此处。');
  table('binding-table', ['主体', '组织', '应用', '角色', '范围', '到期时间', '状态', '操作'], data.bindings.map(row => {
    const expired = row.expires_at && new Date(row.expires_at) <= new Date();
    const active = !row.revoked_at && !expired;
    const label = row.revoked_at ? '已撤销' : expired ? '已过期' : '有效';
    return [names.get(row.principal_id) || row.principal_id, row.org_id, row.app_id,
      `${row.role_key} · v${row.role_version}`, row.scope_kind === 'organization' ? '整个组织' : `${row.scope_kind} · ${row.scope_ref}`,
      formatDate(row.expires_at), label, active ? actionButton('撤销', async () => {
        if (!window.confirm('撤销这条角色授权？')) return;
        await submit({operation: 'revoke_binding', orgId: row.org_id, appId: row.app_id, bindingId: row.id});
      }) : '—'];
  }), '尚未发放角色。');
  for (const select of document.querySelectorAll('select[data-options]')) {
    const source = select.dataset.options;
    setOptions(select, data[source].map(row => [row.id, source === 'principals' ? principalName(row) : `${row.name} · ${row.id}`]));
  }
  grantOptions();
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
    const status = await response.json().catch(() => ({}));
    const detail = status.message ? ` ${status.message}` : '';
    throw new Error(response.status === 401 || response.status === 403 ? '权限不足或会话已失效。' : `保存失败。${detail}`);
  }
  try {
    await readDashboard();
    showStatus('操作已保存。');
  } catch (error) {
    showStatus(`操作已保存。${error.message}`, true);
  }
}

function formPayload(form) {
  const fields = Object.fromEntries(new FormData(form));
  const operation = form.dataset.command;
  if (operation === 'json') {
    try { return JSON.parse(fields.command); } catch { throw new Error('请输入有效的 JSON。'); }
  }
  for (const input of form.querySelectorAll('input[type="checkbox"]')) fields[input.name] = input.checked;
  if (operation === 'put_binding') {
    const binding = {orgId: fields.orgId, appId: fields.appId, principalId: fields.principalId,
      role: JSON.parse(fields.role), scope: JSON.parse(fields.scope),
      expiresAt: fields.expiresAt ? new Date(fields.expiresAt).toISOString() : null};
    const key = JSON.stringify(binding);
    const previous = pendingGrants.get(form);
    binding.id = previous?.key === key ? previous.id : crypto.randomUUID();
    pendingGrants.set(form, {key, id: binding.id});
    return {operation, binding};
  }
  if (operation === 'publish_role') {
    fields.role = {key: fields.key.trim(), version: Number(fields.version)};
    fields.permissions = fields.permissions.split(/[\n,]/).map(value => value.trim()).filter(Boolean);
    delete fields.key;
    delete fields.version;
  }
  for (const key of ['appId', 'orgId', 'name']) if (typeof fields[key] === 'string') fields[key] = fields[key].trim();
  return {operation, ...fields};
}

for (const form of document.querySelectorAll('form[data-command]')) {
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const button = event.submitter || form.querySelector('button[type="submit"]');
    button.disabled = true;
    try {
      await submit(formPayload(form));
      pendingGrants.delete(form);
    } catch (error) { showStatus(error.message, true); }
    finally { button.disabled = false; }
  });
}
grantForm.elements.orgId.addEventListener('change', grantOptions);
grantForm.elements.appId.addEventListener('change', grantOptions);
window.addEventListener('hashchange', showPanel);
showPanel();
readDashboard().catch(error => showStatus(error.message, true));
