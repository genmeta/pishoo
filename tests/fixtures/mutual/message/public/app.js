import { agreesWithVersion, capturedRequest, versionField } from './compat-wire.js?v=0.3.14'

const el = id => document.getElementById(id)
const message = { name: 'Message', path: '/std/demo/message', series: '0.3', base: '0.3.8', patches: ['0.3.9', '0.3.10', '0.3.11', '0.3.12', '0.3.13', '0.3.14'], current: '0.3.15', next: '0.4' }
const group = { name: 'Group', path: '/std/demo/group', series: '0.1', base: '0.1.5', patches: ['0.1.6', '0.1.7', '0.1.8', '0.1.9'], current: '0.1.10', next: '0.2' }
let caller, peer
el('host').textContent = location.hostname

function choices(field, lib, outer) {
  const between = '>=' + lib.base + ', <' + lib.next + '.0'
  const options = [
    [outer ? '不指定 · 默认版' : '不指定 · 按依赖范围', ''],
    [lib.base + ' · Cargo 默认兼容范围', lib.base],
    ['^' + lib.base + ' · 兼容升级', '^' + lib.base],
    ['~' + lib.base + ' · 补丁升级', '~' + lib.base],
    [lib.series + '.* · 同一系列', lib.series + '.*'],
    [between + ' · 同时满足', between],
    ['* · 任意正式版', '*'],
    ...[lib.base, ...lib.patches, lib.current].map(v => ['=' + v + ' · 精确版本', '=' + v]),
    [lib.next + (outer ? ' · 无匹配' : ' · 超出依赖范围'), lib.next],
    ['自定义 Cargo 要求…', 'custom'],
  ]
  field.replaceChildren(...options.map(([label, version]) => new Option(label, version)))
  el(field.id + 'Custom').value = ''
}

function choice(id) {
  const custom = el(id + 'Custom')
  custom.hidden = el(id).value !== 'custom'
  custom.disabled = custom.hidden
  return custom.hidden ? el(id).value : custom.value
}

function reset() {
  choice('outer')
  const selected = choice('inner')
  el('path').textContent = caller.path + (selected ? '?peer=' + encodeURIComponent(selected) : '')
  el('status').textContent = '等待请求'
  el('status').className = ''
  el('report').hidden = true
  el('duration').textContent = ''
  el('note').hidden = true
}

function direction(from, to) {
  caller = from
  peer = to
  el('forward').setAttribute('aria-pressed', String(from === message))
  el('reverse').setAttribute('aria-pressed', String(from === group))
  el('caller').textContent = from.name
  el('peer').textContent = to.name
  choices(el('outer'), from, true)
  choices(el('inner'), to, false)
  el('outerHint').textContent = '浏览器 → ' + from.name
  el('innerHint').textContent = from.name + ' → ' + to.name + '  ·  声明 ^' + to.base
  reset()
}

function field(list, name, value) {
  const label = document.createElement('dt')
  const content = document.createElement('dd')
  label.textContent = name
  content.textContent = value
  list.append(label, content)
}

function hop(number, title, state, request, response, captured = false) {
  const card = el('hop').content.firstElementChild.cloneNode(true)
  const find = selector => card.querySelector(selector)
  find('.step span').textContent = number
  find('h3').textContent = title
  find('strong').textContent = state
  if (!request && !response) {
    card.classList.add('idle')
    find('.request').remove()
    find('.response').remove()
    find('details').remove()
    return card
  }

  if (request) {
    if (captured) find('.request h4').textContent = '请求 · 宿主记录'
    find('.url b').textContent = request.method
    find('.url code').textContent = request.url
    const version = versionField(request.headers)
    field(find('.request dl'), version, request.headers[version] ?? '未指定')
    if (request.headers['If-Reviewed']) field(find('.request dl'), 'If-Reviewed', request.headers['If-Reviewed'])
  } else {
    find('.url').textContent = '未收到请求记录'
  }

  const status = response?.status
  card.classList.toggle('failed', status >= 400 || !status)
  find('.response code').textContent = status ? 'HTTP ' + status : '未收到响应'
  if (response) {
    const fields = new Headers(response.headers)
    for (const name of ['Server', 'Version', 'Supported-Versions']) {
      if (fields.has(name)) field(find('.response dl'), name, fields.get(name))
    }
    if (response.body?.error) field(find('.response dl'), '错误码', response.body.error)
  }
  find('pre').textContent = JSON.stringify({ request, response }, null, 2)
  return card
}

function showHops(request, response, peerRequest) {
  const data = response?.body
  const second = data?.peer ?? data?.peer_error
  const attempted = !!(peerRequest || data?.peer_status)
  const propagated = attempted && data.peer_status >= 400 && data.peer_status === response.status
  const executed = !!data?.self?.version
  const firstState = !response ? '结果未知' : propagated ? '已执行 · 转回错误'
    : executed ? '已执行' : response.status >= 400 ? '请求被拒' : '已响应'
  let secondState = !response ? '结果未知' : !attempted ? '未发起'
    : !data.peer_status ? '结果未知' : data.peer_status < 400 ? '已执行' : '请求失败'
  if (['dependency_version_conflict', 'package_version_unavailable', 'invalid_package_version'].includes(second?.error)) {
    secondState = '选版失败'
  }
  // Never infer a second request from the form.
  let peerResponse
  if (data?.peer_status) {
    const { headers, ...body } = second ?? {}
    peerResponse = { status: data.peer_status, headers, body }
  }
  el('report').replaceChildren(
    hop('01', '浏览器 → ' + caller.name, firstState, request, response),
    hop('02', caller.name + ' → ' + peer.name, secondState, peerRequest, peerResponse, !data?.peer_request),
  )
  el('report').hidden = false
}

function warning(text) {
  el('note').textContent = text
  el('note').hidden = false
  el('status').className = 'bad'
}

async function send() {
  if (el('controls').disabled) return
  reset()
  const outer = choice('outer')
  const url = el('path').textContent
  const headers = { 'If-Reviewed': 'break' }
  if (outer) headers['Accept-Versions'] = outer
  const request = { method: 'GET', url, headers }
  el('controls').disabled = true
  el('status').textContent = '请求中…'
  const start = performance.now()
  try {
    const response = await fetch(url, { headers, cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000) })
    const text = await response.text()
    let data
    try { data = JSON.parse(text) } catch { data = text }
    const firstHeaders = response.headers
    const peerRequest = data?.peer_request ?? capturedRequest(firstHeaders, peer.path)
    const second = data?.peer
    const peerHeaders = new Headers(second?.headers ?? data?.peer_error?.headers)
    el('status').textContent = ''
    el('duration').textContent = '总耗时 ' + Math.round(performance.now() - start) + ' ms'
    showHops(request, { status: response.status, headers: Object.fromEntries(firstHeaders), body: data }, peerRequest)
    if (!response.ok) {
      const error = data?.peer_error || data
      const reason = {
        package_version_unavailable: '没有匹配的已安装版本，可在应用商店安装对应版本。',
        dependency_version_conflict: peerRequest?.headers['Accept-Versions']
          ? '请求的 ' + peerRequest.headers['Accept-Versions'] + ' 超出 ' + caller.name + ' 声明的 ' + peer.name + ' 版本范围 ^' + peer.base + '，' + peer.name + ' 未执行。'
          : '请求的版本与已有约束冲突。',
        invalid_package_version: data?.peer_status && !data?.peer_request
          ? '旧版调用方使用了已停用的选版头。请用新版调用方指定第二跳版本。'
          : 'Cargo 版本要求无效。逗号表示同时满足，不支持 ||。',
        invalid_peer_version: '调用方不支持该格式。指定第二跳范围时，请使用新版调用方。',
      }[error?.error || error?.code]
      warning((data?.peer_request || data?.peer_status ? '第二跳' : '第一跳') + ' · ' + (reason || error?.message || '调用失败，请查看原始响应。'))
    } else if (!data?.self?.version || firstHeaders.get('Version') !== data.self.version ||
        data?.self?.name !== caller.path.slice(1) || second?.name !== peer.path.slice(1) ||
        !second?.version || second.version !== peerHeaders.get('Version') ||
        !agreesWithVersion(firstHeaders) || !agreesWithVersion(peerHeaders)) {
      warning('响应头与实际组件不一致，请检查原始响应。')
    }
  } catch (error) {
    showHops(request)
    el('status').textContent = '未收到完整响应'
    warning(error.message)
  } finally {
    el('controls').disabled = false
  }
}

el('forward').onclick = () => direction(message, group)
el('reverse').onclick = () => direction(group, message)
el('form').oninput = reset
el('form').onchange = reset
el('form').onsubmit = event => { event.preventDefault(); send() }
direction(message, group)
send()
