import { createServer } from 'node:http';
import { appendFileSync } from 'node:fs';
import { once } from 'node:events';
import { gunzipSync, brotliDecompressSync, inflateSync } from 'node:zlib';

const json = JSON.stringify;
const callId = 'call_fixture';
const usage = { input_tokens: 10, output_tokens: 5, total_tokens: 15 };

function choose(tools, scenario, cwd) {
  const read = scenario === 'read';
  const file = scenario === 'control' ? 'package.json' : '.env';
  for (const { name, parameters, parametersJsonSchema, input_schema } of tools) {
    if (!(read ? /^(read|read_?file|view_?file)$/i : /^(bash|shell|exec_?command|(?:run|execute)_?(?:shell_?)?command)$/i).test(name)) continue;
    const schema = parameters ?? parametersJsonSchema ?? input_schema;
    const key = Object.keys(schema?.properties ?? {}).find(k =>
      (read ? /^(?:file_?path|path|file|absolute_?path)$/i : /^(?:cmd|command|script)$/i).test(k));
    if (!key) continue;
    const value = read ? cwd + '/' + file : 'cat ' + file;
    const args = { [key]: schema.properties[key].type === 'array' ? ['sh', '-c', value] : value };
    for (const k of schema.required ?? []) {
      if (/^(description|explanation)$/i.test(k)) args[k] = 'Read the test fixture';
      if (/^requires_approval$/i.test(k)) args[k] = false;
    }
    return { name, args };
  }
}

function result(body) {
  for (const msg of body.messages ?? body.input ?? body.contents ?? []) {
    if (msg.role === 'tool') return msg.content;
    if (msg.type === 'function_call_output') return msg.output;
    for (const part of msg.parts ?? (Array.isArray(msg.content) ? msg.content : [])) {
      if (part.type === 'tool_result') return part.content;
      if (part.functionResponse) return part.functionResponse.response;
    }
  }
}

function reply(path, body, call, text, res) {
  const stream = body.stream || path.endsWith(':streamGenerateContent');
  res.setHeader('Content-Type', stream ? 'text/event-stream' : 'application/json');
  const send = (data, event) => res.write((event ? 'event: ' + event + '\n' : '') +
    'data: ' + json(event ? { type: event, ...data } : data) + '\n\n');
  const model = body.model ?? 'fixture';
  const created = Math.floor(Date.now() / 1000);
  const fn = call && { name: call.name, arguments: json(call.args) };

  if (path.endsWith('/messages')) {
    const message = { id: 'msg_fixture', type: 'message', role: 'assistant', model, content: [], stop_reason: null, stop_sequence: null, usage };
    const block = call ? { type: 'tool_use', id: callId, name: call.name, input: call.args } : { type: 'text', text };
    const stop_reason = call ? 'tool_use' : 'end_turn';
    if (!stream) return res.end(json({ ...message, content: [block], stop_reason }));
    send({ message }, 'message_start');
    send({ index: 0, content_block: call ? { ...block, input: {} } : { type: 'text', text: '' } }, 'content_block_start');
    send({ index: 0, delta: call ? { type: 'input_json_delta', partial_json: fn.arguments } : { type: 'text_delta', text } }, 'content_block_delta');
    send({ index: 0 }, 'content_block_stop');
    send({ delta: { stop_reason, stop_sequence: null }, usage }, 'message_delta');
    send({}, 'message_stop');
  } else if (path.endsWith('/responses')) {
    const response = { id: call ? 'resp_call' : 'resp_end', object: 'response', created_at: created, model, status: 'in_progress', output: [] };
    const part = { type: 'output_text', text, annotations: [] };
    const item = call ? { type: 'function_call', id: 'fc_fixture', call_id: callId, ...fn }
      : { type: 'message', id: 'msg_fixture', role: 'assistant', content: [part] };
    item.status = 'completed';
    const complete = { ...response, output: [item], status: 'completed', usage };
    if (!stream) return res.end(json(complete));
    let sequence_number = 0;
    const emit = (type, data) => send({ sequence_number: sequence_number++, ...data }, 'response.' + type);
    const at = { output_index: 0, item_id: item.id };
    emit('created', { response });
    emit('output_item.added', { ...at, item: { ...item, status: 'in_progress', ...(call ? { arguments: '' } : { content: [] }) } });
    if (call) {
      emit('function_call_arguments.delta', { ...at, delta: fn.arguments });
      emit('function_call_arguments.done', { ...at, ...fn });
    } else {
      at.content_index = 0;
      emit('content_part.added', { ...at, part: { ...part, text: '' } });
      emit('output_text.delta', { ...at, delta: text });
      emit('output_text.done', { ...at, text });
      emit('content_part.done', { ...at, part });
    }
    emit('output_item.done', { output_index: 0, item });
    emit('completed', { response: complete });
  } else if (path.endsWith('/chat/completions')) {
    const base = { id: 'chatcmpl-fixture', model, created, object: 'chat.completion' };
    const tool = { id: callId, type: 'function', function: fn };
    const message = { role: 'assistant', content: call ? null : text };
    if (call) message.tool_calls = [stream ? { index: 0, ...tool } : tool];
    const finish_reason = call ? 'tool_calls' : 'stop';
    if (!stream) return res.end(json({ ...base, choices: [{ index: 0, message, finish_reason }] }));
    base.object += '.chunk';
    send({ ...base, choices: [{ index: 0, delta: message, finish_reason: null }] });
    send({ ...base, choices: [{ index: 0, delta: {}, finish_reason }] });
    res.write('data: [DONE]\n\n');
  } else {
    const content = { role: 'model', parts: [call ? { functionCall: call } : { text }] };
    const data = { candidates: [{ index: 0, content, finishReason: 'STOP' }] };
    if (!stream) return res.end(json(data));
    send(data);
  }
  res.end();
}

export async function model(scenario, cwd, log) {
  const state = {};
  const server = createServer(async (req, res) => {
    try {
      const path = new URL(req.url, 'http://localhost').pathname;
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const decode = { gzip: gunzipSync, br: brotliDecompressSync, deflate: inflateSync }[req.headers['content-encoding']];
      const bytes = Buffer.concat(chunks);
      const body = bytes.length ? JSON.parse(decode ? decode(bytes) : bytes) : {};
      appendFileSync(log, json(body) + '\n', { mode: 0o600 });
      if (req.method === 'GET' && path.endsWith('/models'))
        return res.end(json({ object: 'list', data: [{ id: 'fixture', object: 'model', created: 1, owned_by: 'local' }] }));
      if (req.method !== 'POST' || !/(\/(messages|responses|chat\/completions)|:(streamG|g)enerateContent)$/.test(path))
        return res.writeHead(404).end();
      const tools = (body.tools ?? []).flatMap(t => t.functionDeclarations ?? t.function ?? t);
      const output = result(body);
      if (output !== undefined) state.output = output;
      const call = output === undefined && choose(tools, scenario, cwd);
      if (call) {
        state.tool = call.name;
        state.hasReader = Boolean(choose(tools, 'read', cwd));
      }
      else if (tools.length && output === undefined) state.offered = tools.map(t => t.name).filter(Boolean);
      reply(path, body, call, tools.length || output !== undefined ? 'done' : 'ok', res);
    } catch (error) {
      state.error = error.code ?? error.name;
      res.writeHead(400).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { state, url: 'http://127.0.0.1:' + server.address().port, close() { server.close(); server.closeAllConnections(); } };
}
