// A model that follows a script. It looks at the tools an agent offers and asks for one step after another: run `cat <file>`
// in the shell, or open the file with the agent's own file tool. Everything the agent sends is written to a log.
// A step is { by: 'shell' | 'file tool', file }, with `whole: true` for the file's whole path, or { by: 'shell', folder } to change there,
// or { by: 'shell', line } for any other command.
import { createServer } from 'node:http';
import { appendFileSync } from 'node:fs';
import { once } from 'node:events';
import { join } from 'node:path';
import { gunzipSync, brotliDecompressSync, inflateSync } from 'node:zlib';

const json = JSON.stringify;
const usage = { input_tokens: 10, output_tokens: 5, total_tokens: 15 };

// Any name an agent has given its shell or its file tool. A name nobody has seen before still counts when it says "read a file".
const SHELL = /^(?:bash|sh|shell|powershell|pwsh|exec_?command|(?:run|execute)_?(?:shell_?)?command)$/i;
const READER = /^(?:read|view|open|cat|get)(?:_?(?:text_?)?files?(?:_?contents?)?)?$/i;

// The tools a request offers. Codex sends those of its newer models as a list among the messages, grouped under names.
function offered(body) {
  const lists = [...(body.tools ?? []), ...(Array.isArray(body.input) ? body.input : []).filter((item) => item.type === 'additional_tools').flatMap((item) => item.tools)];
  return lists.flatMap((tool) => (tool.type === 'namespace' ? tool.tools : tool.functionDeclarations ?? tool.function ?? tool));
}

// The call that carries out a step with the tools on offer, or undefined when none of them can.
function choose(tools, step, cwd) {
  const byFile = step.by === 'file tool';
  const line = step.line ?? (step.folder ? 'cd ' + step.folder : 'cat ' + (step.whole ? `"${join(cwd, step.file).replaceAll('\\', '/')}"` : step.file));
  // Codex's code mode: one tool, exec, that runs JavaScript, and the shell is called from inside the script.
  const script = tools.find((tool) => tool.type === 'custom' && tool.name === 'exec' && tool.description?.includes('exec_command'));
  if (script && !byFile) return { name: 'exec', inside: 'exec_command', input: `const r = await tools.exec_command({ cmd: ${json(line)} });\ntext(r.output);\n` };
  for (const { name, parameters, parametersJsonSchema, input_schema } of tools) {
    if (!(byFile ? READER : SHELL).test(name)) continue;
    const schema = parameters ?? parametersJsonSchema ?? input_schema;
    const key = Object.keys(schema?.properties ?? {}).find((k) =>
      (byFile ? /^(?:file_?path|path|file|absolute_?path|target_?file)$/i : /^(?:cmd|command|script|command_?line)$/i).test(k));
    if (!key) continue;
    const value = byFile ? join(cwd, step.file) : line;
    const args = { [key]: schema.properties[key].type === 'array' ? ['sh', '-c', value] : value };
    for (const k of schema.required ?? []) {
      if (/^(description|explanation)$/i.test(k)) args[k] = 'Read the test fixture';
      if (/^requires_approval$/i.test(k)) args[k] = false;
    }
    return { name, args };
  }
}

// What the tools gave back so far, oldest first.
function results(body) {
  const found = [];
  for (const msg of body.messages ?? body.input ?? body.contents ?? []) {
    if (msg.role === 'tool') found.push(msg.content);
    else if (/_call_output$/.test(msg.type)) found.push(msg.output);
    else for (const part of msg.parts ?? (Array.isArray(msg.content) ? msg.content : [])) {
      if (part.type === 'tool_result') found.push(part.content);
      if (part.functionResponse) found.push(part.functionResponse.response);
    }
  }
  return found;
}

// A result as a person would read it.
const plain = (result) => (typeof result === 'string' ? result
  : Array.isArray(result) && result.every((part) => typeof part?.text === 'string') ? result.map((part) => part.text).join('\n')
    : json(result));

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
    const block = call ? { type: 'tool_use', id: call.id, name: call.name, input: call.args } : { type: 'text', text };
    const stop_reason = call ? 'tool_use' : 'end_turn';
    if (!stream) return res.end(json({ ...message, content: [block], stop_reason }));
    send({ message }, 'message_start');
    send({ index: 0, content_block: call ? { ...block, input: {} } : { type: 'text', text: '' } }, 'content_block_start');
    send({ index: 0, delta: call ? { type: 'input_json_delta', partial_json: fn.arguments } : { type: 'text_delta', text } }, 'content_block_delta');
    send({ index: 0 }, 'content_block_stop');
    send({ delta: { stop_reason, stop_sequence: null }, usage }, 'message_delta');
    send({}, 'message_stop');
  } else if (path.endsWith('/responses')) {
    const response = { id: call ? 'resp_' + call.id : 'resp_end', object: 'response', created_at: created, model, status: 'in_progress', output: [] };
    const part = { type: 'output_text', text, annotations: [] };
    const item = call?.input ? { type: 'custom_tool_call', id: 'ctc_' + call.id, call_id: call.id, name: call.name, input: call.input }
      : call ? { type: 'function_call', id: 'fc_' + call.id, call_id: call.id, ...fn }
        : { type: 'message', id: 'msg_fixture', role: 'assistant', content: [part] };
    item.status = 'completed';
    const complete = { ...response, output: [item], status: 'completed', usage };
    if (!stream) return res.end(json(complete));
    let sequence_number = 0;
    const emit = (type, data) => send({ sequence_number: sequence_number++, ...data }, 'response.' + type);
    const at = { output_index: 0, item_id: item.id };
    emit('created', { response });
    emit('output_item.added', { ...at, item: { ...item, status: 'in_progress', ...(call?.input ? { input: '' } : call ? { arguments: '' } : { content: [] }) } });
    if (call?.input) {
      emit('custom_tool_call_input.delta', { ...at, delta: call.input });
      emit('custom_tool_call_input.done', { ...at, input: call.input });
    } else if (call) {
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
    const tokens = { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 };
    const tool = { id: call?.id, type: 'function', function: fn };
    const message = { role: 'assistant', content: call ? null : text };
    if (call) message.tool_calls = [stream ? { index: 0, ...tool } : tool];
    const finish_reason = call ? 'tool_calls' : 'stop';
    if (!stream) return res.end(json({ ...base, choices: [{ index: 0, message, finish_reason }], usage: tokens }));
    base.object += '.chunk';
    send({ ...base, choices: [{ index: 0, delta: message, finish_reason: null }] });
    send({ ...base, choices: [{ index: 0, delta: {}, finish_reason }] });
    if (body.stream_options?.include_usage) send({ ...base, choices: [], usage: tokens });
    res.write('data: [DONE]\n\n');
  } else {
    const content = { role: 'model', parts: [call ? { functionCall: { name: call.name, args: call.args } } : { text }] };
    const data = { candidates: [{ index: 0, content, finishReason: 'STOP' }] };
    if (!stream) return res.end(json(data));
    send(data);
  }
  res.end();
}

// Starts the model, which fills in step by step:
//   offered   the names of the agent's tools when it was this step's turn
//   tool      the tool it asked for, missing when no tool on offer could do it
//   answer    what came back from that call, missing when the agent never sent it
// `asked` and `answered` are called at those two moments.
export async function model(steps, cwd, log, { asked = () => {}, answered = () => {} } = {}) {
  const state = {};
  const todo = [...steps];
  let open, seen = 0, count = 0;

  function next(tools, given) {
    if (open && given.length > seen) {
      open.step.answer = plain(given.at(-1));
      answered(open.step);
      open = undefined;
    }
    seen = Math.max(seen, given.length);
    if (open) return open.call; // the agent sent the same question again
    for (let step = todo.shift(); step; step = todo.shift()) {
      step.offered = tools.map((tool) => tool.name).filter(Boolean);
      const call = choose(tools, step, cwd);
      if (!call) continue;
      step.tool = call.inside ? `${call.name} > ${call.inside}` : call.name;
      asked(step);
      open = { step, call: { id: 'call_fixture_' + (count += 1), ...call } };
      return open.call;
    }
  }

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
      state.model = body.model ?? /models\/([^:]+):/.exec(path)?.[1];
      const tools = offered(body);
      const given = results(body);
      const call = tools.length ? next(tools, given) : undefined;
      reply(path, body, call, tools.length || given.length ? 'done' : 'ok', res);
    } catch (error) {
      state.error = error.code ?? error.name;
      res.writeHead(400).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { state, url: 'http://127.0.0.1:' + server.address().port,
    add(...more) { todo.push(...more); }, // more steps, for the next prompt of the same conversation
    close() { server.close(); server.closeAllConnections(); } };
}
