/**
 * The playground's request bodies and answers: a composed request as the body each endpoint's
 * dialect takes, a body read back into the form, and the text, finish reason and usage of an answer,
 * whether it came whole or as events.
 */

import {
  ENDPOINTS,
  endpointAllowsStream,
  endpointOfPath,
  endpointUsesChatForm,
  isEndpoint,
  type Endpoint,
} from './endpoints';
import {
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENT_TOTAL_BYTES,
  attachmentsBytes,
  audioFormat,
  base64Bytes,
  dataUrl,
  fallbackAttachmentName,
  formatBytes,
  kindOf,
  newAttachmentId,
  parseDataUrl,
  type Attachment,
  type AttachmentKind,
} from './attachments';

export type { Endpoint };
export { ENDPOINTS, endpointAllowsStream, endpointOfPath, endpointUsesChatForm, isEndpoint };

/** The admin API attaches this for speech-to-text; the gateway turns it into multipart. */
export const PLAYGROUND_FILE = '_playground_file';

export type Role = 'user' | 'assistant';

export interface Turn {
  role: Role;
  text: string;
  /** Files sent inline with the message, as base64 parts. */
  attachments: Attachment[];
}

/** A blank turn. */
export function newTurn(role: Role): Turn {
  return { role, text: '', attachments: [] };
}

/** The form: what the composer edits. Numbers are kept as typed ('' when unset). */
export interface Composer {
  endpoint: Endpoint;
  model: string;
  system: string;
  turns: Turn[];
  /** The embeddings input, one text per line. */
  input: string;
  /** Text-to-speech */
  speechInput: string;
  voice: string;
  /** Rerank */
  rerankQuery: string;
  rerankDocuments: string;
  rerankTopN: string;
  /** Speech-to-text (uploaded file, base64 without a data-URL prefix) */
  audioFileName: string;
  audioFileBase64: string;
  /** Text-to-speech reference clip for voice-cloning style models (optional, base64). */
  speechRefFileName: string;
  speechRefFileBase64: string;
  /** Decisions / System One (Clef, Jev, …) */
  decisionState: string;
  decisionQuestions: string;
  temperature: string;
  topP: string;
  maxTokens: string;
  /** Stop sequences, one per line (at most four). */
  stop: string;
  stream: boolean;
}

/** Messages needs a cap on the answer; the form starts with this one. */
export const DEFAULT_MAX_TOKENS = '1024';

export function emptyComposer(endpoint: Endpoint = 'chat_completions', model = ''): Composer {
  return {
    endpoint,
    model,
    system: '',
    turns: [newTurn('user')],
    input: '',
    speechInput: '',
    voice: 'alloy',
    rerankQuery: '',
    rerankDocuments: '',
    rerankTopN: '',
    audioFileName: '',
    audioFileBase64: '',
    speechRefFileName: '',
    speechRefFileBase64: '',
    decisionState: 'Describe the situation to decide on.',
    decisionQuestions: JSON.stringify(
      {
        urgent: { type: 'noul', instructions: 'Is this urgent?' },
      },
      null,
      2,
    ),
    temperature: '',
    topP: '',
    maxTokens: endpoint === 'messages' ? DEFAULT_MAX_TOKENS : '',
    stop: '',
    stream: endpointAllowsStream(endpoint),
  };
}

type Json = Record<string, unknown>;

const DEFAULT_CLEF_MODEL = 'clef-flash';

function decisionModelSelector(model: string): string {
  const m = model.trim();
  if (!m) return DEFAULT_CLEF_MODEL;
  if (m === 'clef-flash' || m === 'clef') return m;
  if (m.includes('clef-flash')) return 'clef-flash';
  if (m.endsWith('/clef')) return 'clef';
  return m;
}

function parseJsonOrText(text: string): string | Json {
  const t = text.trim();
  if (!t) return '';
  if (t.startsWith('{') || t.startsWith('[')) {
    try {
      return JSON.parse(t) as Json;
    } catch {
      return t;
    }
  }
  return t;
}

function isObject(v: unknown): v is Json {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function num(text: string): number | null {
  if (text.trim() === '') return null;
  const n = Number(text);
  return Number.isFinite(n) ? n : null;
}

function lines(text: string): string[] {
  return text
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
}

/** A form value out of range, by field, or nothing when the form can be sent. */
export function composerErrors(c: Composer): Partial<Record<keyof Composer, string>> {
  const errors: Partial<Record<keyof Composer, string>> = {};
  if (!c.model) errors.model = 'Choose a model.';
  switch (c.endpoint) {
    case 'embeddings':
      if (lines(c.input).length === 0) errors.input = 'Enter the text to embed.';
      return errors;
    case 'speech':
      if (!c.speechInput.trim()) errors.speechInput = 'Enter the text to speak.';
      if (!c.voice.trim()) errors.voice = 'Enter a voice id.';
      return errors;
    case 'transcriptions':
      if (!c.audioFileBase64) errors.audioFileBase64 = 'Choose an audio file to transcribe.';
      return errors;
    case 'rerank':
      if (!c.rerankQuery.trim()) errors.rerankQuery = 'Enter a query.';
      if (lines(c.rerankDocuments).length === 0) errors.rerankDocuments = 'Enter at least one document.';
      return errors;
    case 'decisions': {
      if (!c.decisionState.trim()) errors.decisionState = 'Enter a state to evaluate.';
      if (!c.decisionQuestions.trim()) errors.decisionQuestions = 'Enter the questions JSON.';
      else {
        try {
          const q = JSON.parse(c.decisionQuestions) as unknown;
          if (typeof q !== 'object' || q === null || Array.isArray(q))
            errors.decisionQuestions = 'Questions must be a JSON object.';
        } catch {
          errors.decisionQuestions = 'Questions must be valid JSON.';
        }
      }
      return errors;
    }
    default:
      break;
  }
  const t = num(c.temperature);
  if (c.temperature.trim() && (t === null || t < 0 || t > 2))
    errors.temperature = 'Enter a number from 0 to 2.';
  const p = num(c.topP);
  if (c.topP.trim() && (p === null || p < 0 || p > 1)) errors.topP = 'Enter a number from 0 to 1.';
  const m = num(c.maxTokens);
  if (c.maxTokens.trim() && (m === null || m < 1 || !Number.isInteger(m)))
    errors.maxTokens = 'Enter a whole number of tokens.';
  if (c.endpoint === 'messages' && !c.maxTokens.trim()) errors.maxTokens = 'Messages needs a maximum.';
  if (lines(c.stop).length > 4) errors.stop = 'Up to four stop sequences.';
  const all = c.turns.flatMap((t) => t.attachments);
  if (c.endpoint !== 'chat_completions' && all.some((a) => a.kind === 'audio'))
    errors.turns = 'Audio attachments need the Chat endpoint; Messages and Responses have no audio part.';
  else if (
    c.endpoint === 'messages' &&
    all.some((a) => a.kind === 'document' && a.mime !== 'application/pdf' && a.mime !== 'text/plain')
  )
    errors.turns = 'The Messages endpoint takes PDF and plain-text documents.';
  else if (all.some((a) => a.size > MAX_ATTACHMENT_BYTES))
    errors.turns = `An attachment is over the ${formatBytes(MAX_ATTACHMENT_BYTES)} per-file limit.`;
  else if (attachmentsBytes(c.turns) > MAX_ATTACHMENT_TOTAL_BYTES)
    errors.turns = `Attachments add up to ${formatBytes(attachmentsBytes(c.turns))}; the limit is ${formatBytes(MAX_ATTACHMENT_TOTAL_BYTES)}.`;
  else if (!c.turns.some((t) => t.text.trim() || t.attachments.length > 0))
    errors.turns = 'Write a message or attach a file.';
  return errors;
}

/** Chat-style endpoints, whose turns carry content. */
type ChatEndpoint = 'chat_completions' | 'messages' | 'responses';

const TEXT_PART: Record<ChatEndpoint, string> = {
  chat_completions: 'text',
  messages: 'text',
  responses: 'input_text',
};

const isChatEndpoint = (e: Endpoint): e is ChatEndpoint =>
  e === 'chat_completions' || e === 'messages' || e === 'responses';

/** One attachment as a content part of the given dialect, or null when the dialect has no part for it. */
function attachmentPart(endpoint: ChatEndpoint, a: Attachment): Json | null {
  if (endpoint === 'chat_completions') {
    if (a.kind === 'image') return { type: 'image_url', image_url: { url: dataUrl(a) } };
    if (a.kind === 'audio')
      return { type: 'input_audio', input_audio: { data: a.data, format: audioFormat(a.mime) } };
    return { type: 'file', file: { filename: a.name, file_data: dataUrl(a) } };
  }
  if (endpoint === 'messages') {
    if (a.kind === 'audio') return null;
    return {
      type: a.kind === 'image' ? 'image' : 'document',
      source: { type: 'base64', media_type: a.mime, data: a.data },
      ...(a.kind === 'document' ? { title: a.name } : {}),
    };
  }
  if (a.kind === 'image') return { type: 'input_image', image_url: dataUrl(a) };
  if (a.kind === 'audio') return null;
  return { type: 'input_file', filename: a.name, file_data: dataUrl(a) };
}

/** The content value for a turn: plain text when it carries no files, parts otherwise. */
function turnContent(endpoint: ChatEndpoint, turn: Turn): string | Json[] {
  if (turn.attachments.length === 0) return turn.text;
  const parts: Json[] = [];
  if (turn.text.trim()) parts.push({ type: TEXT_PART[endpoint], text: turn.text });
  for (const a of turn.attachments) {
    const part = attachmentPart(endpoint, a);
    if (part) parts.push(part);
  }
  return parts;
}

function attachmentFrom(
  kind: AttachmentKind | null,
  name: string | undefined,
  mime: string,
  data: string,
): Attachment | null {
  if (!kind) return null;
  return {
    id: newAttachmentId(),
    name: name?.trim() || fallbackAttachmentName(kind, mime),
    mime,
    kind,
    data,
    size: base64Bytes(data),
  };
}

const str = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined);

/**
 * One content part as an attachment, for the kinds each dialect writes. `'unsupported'` marks a part
 * the form cannot hold (a remote URL, a provider file id), which keeps the form out of editing a body
 * it cannot losslessly rewrite.
 */
function attachmentFromPart(part: Json, endpoint: ChatEndpoint): Attachment | null | 'unsupported' {
  const type = typeof part.type === 'string' ? part.type : '';
  if (endpoint === 'chat_completions') {
    if (type === 'image_url') {
      const u = part.image_url;
      const url = typeof u === 'string' ? u : isObject(u) ? str(u.url) : undefined;
      const d = url ? parseDataUrl(url) : null;
      if (!d) return 'unsupported';
      const kind = kindOf(d.mime);
      return kind === 'image' ? attachmentFrom('image', undefined, d.mime, d.data) : 'unsupported';
    }
    if (type === 'file') {
      const f = isObject(part.file) ? part.file : null;
      const d = f && typeof f.file_data === 'string' ? parseDataUrl(f.file_data) : null;
      if (!f || !d) return 'unsupported';
      return attachmentFrom('document', str(f.filename), d.mime, d.data) ?? 'unsupported';
    }
    if (type === 'input_audio') {
      const a = isObject(part.input_audio) ? part.input_audio : null;
      if (!a || typeof a.data !== 'string') return 'unsupported';
      const mime = a.format === 'mp3' ? 'audio/mpeg' : 'audio/wav';
      return attachmentFrom('audio', undefined, mime, a.data);
    }
    return 'unsupported';
  }
  if (endpoint === 'messages') {
    if (type === 'image' || type === 'document') {
      const source = isObject(part.source) ? part.source : null;
      if (source?.type !== 'base64') return 'unsupported';
      const mime = typeof source.media_type === 'string' ? source.media_type : '';
      const data = typeof source.data === 'string' ? source.data : '';
      if (!data) return 'unsupported';
      const want = type === 'image' ? 'image' : 'document';
      if (kindOf(mime) !== want) return 'unsupported';
      const name = type === 'document' ? str(part.title) : undefined;
      return attachmentFrom(want, name, mime, data);
    }
    return 'unsupported';
  }
  // responses
  if (type === 'input_image') {
    const u = part.image_url;
    const url = typeof u === 'string' ? u : isObject(u) ? str(u.url) : undefined;
    const d = url ? parseDataUrl(url) : null;
    if (!d) return 'unsupported';
    return (
      attachmentFrom(kindOf(d.mime) === 'image' ? 'image' : null, undefined, d.mime, d.data) ?? 'unsupported'
    );
  }
  if (type === 'input_file') {
    const d = typeof part.file_data === 'string' ? parseDataUrl(part.file_data) : null;
    if (!d) return 'unsupported';
    return attachmentFrom('document', str(part.filename), d.mime, d.data) ?? 'unsupported';
  }
  return 'unsupported';
}

interface ParsedContent {
  text: string;
  attachments: Attachment[];
  ok: boolean;
}

/** A message's content read back into text plus attachments, whatever the dialect wrote. */
function parseContent(value: unknown, endpoint: ChatEndpoint): ParsedContent {
  if (typeof value === 'string') return { text: value, attachments: [], ok: true };
  if (!Array.isArray(value)) return { text: '', attachments: [], ok: false };
  const texts: string[] = [];
  const attachments: Attachment[] = [];
  let ok = true;
  for (const part of value) {
    if (!isObject(part)) {
      ok = false;
      continue;
    }
    const type = typeof part.type === 'string' ? part.type : '';
    if (type === 'text' || type === 'input_text' || type === 'output_text') {
      if (typeof part.text === 'string') texts.push(part.text);
      else ok = false;
      continue;
    }
    const att = attachmentFromPart(part, endpoint);
    if (att === 'unsupported') {
      ok = false;
      continue;
    }
    if (att) attachments.push(att);
  }
  return { text: texts.join(''), attachments, ok };
}

/** The body the form sends to its endpoint, in that endpoint's dialect. `stream` is sent beside it. */
export function buildBody(c: Composer): Json {
  if (c.endpoint === 'embeddings') {
    const inputs = lines(c.input);
    return { model: c.model, input: inputs.length === 1 ? inputs[0] : inputs };
  }
  if (c.endpoint === 'speech') {
    const body: Json = { model: c.model, input: c.speechInput.trim(), voice: c.voice.trim() };
    if (c.speechRefFileBase64) {
      body.reference_audio = {
        filename: c.speechRefFileName.trim() || 'reference.wav',
        data: c.speechRefFileBase64,
      };
    }
    return body;
  }
  if (c.endpoint === 'transcriptions') {
    return {
      model: c.model,
      [PLAYGROUND_FILE]: {
        field: 'file',
        filename: c.audioFileName.trim() || 'audio.wav',
        data: c.audioFileBase64,
      },
    };
  }
  if (c.endpoint === 'rerank') {
    const docs = lines(c.rerankDocuments);
    const top = num(c.rerankTopN);
    return {
      model: c.model,
      query: c.rerankQuery.trim(),
      documents: docs,
      ...(top !== null ? { top_n: top } : {}),
    };
  }
  if (c.endpoint === 'decisions') {
    return {
      model: decisionModelSelector(c.model),
      state: parseJsonOrText(c.decisionState),
      questions: JSON.parse(c.decisionQuestions) as Json,
    };
  }
  const chatEndpoint = isChatEndpoint(c.endpoint) ? c.endpoint : null;
  const turns = c.turns
    .filter((t) => t.text.trim() || t.attachments.length > 0)
    .map((t) => ({ role: t.role, content: chatEndpoint ? turnContent(chatEndpoint, t) : t.text }));
  const system = c.system.trim() ? c.system : null;
  const body: Json = { model: c.model };
  const temperature = num(c.temperature);
  const topP = num(c.topP);
  const max = num(c.maxTokens);
  const stop = lines(c.stop);
  if (c.endpoint === 'chat_completions') {
    body.messages = [...(system ? [{ role: 'system', content: system }] : []), ...turns];
    if (max !== null) body.max_tokens = max;
    if (stop.length) body.stop = stop;
  } else if (c.endpoint === 'messages') {
    if (system) body.system = system;
    body.messages = turns;
    body.max_tokens = max ?? Number(DEFAULT_MAX_TOKENS);
    if (stop.length) body.stop_sequences = stop;
  } else {
    if (system) body.instructions = system;
    const anyAttachments = c.turns.some((t) => t.attachments.length > 0);
    body.input =
      !anyAttachments && turns.length === 1 && turns[0]?.role === 'user' ? turns[0].content : turns;
    if (max !== null) body.max_output_tokens = max;
  }
  if (temperature !== null) body.temperature = temperature;
  if (topP !== null) body.top_p = topP;
  return body;
}

function numberText(v: unknown): string {
  return typeof v === 'number' && Number.isFinite(v) ? String(v) : '';
}

/**
 * Reads a body back into the form. `exact` says whether the form says all of it: when it does not
 * (tools, images, other members), the playground keeps the body as JSON so nothing is lost.
 */
export function parseBody(endpoint: Endpoint, body: unknown): { composer: Composer; exact: boolean } {
  const c = emptyComposer(endpoint, isObject(body) && typeof body.model === 'string' ? body.model : '');
  if (!isObject(body)) return { composer: c, exact: false };
  if (endpoint === 'embeddings') {
    const input = body.input;
    if (typeof input === 'string') c.input = input;
    else if (Array.isArray(input) && input.every((i) => typeof i === 'string')) c.input = input.join('\n');
  } else if (endpoint === 'speech') {
    if (typeof body.input === 'string') c.speechInput = body.input;
    if (typeof body.voice === 'string') c.voice = body.voice;
    const ref = body.reference_audio;
    if (isObject(ref)) {
      if (typeof ref.filename === 'string') c.speechRefFileName = ref.filename;
      if (typeof ref.data === 'string') c.speechRefFileBase64 = ref.data;
    }
  } else if (endpoint === 'transcriptions') {
    const f = body[PLAYGROUND_FILE];
    if (isObject(f)) {
      if (typeof f.filename === 'string') c.audioFileName = f.filename;
      if (typeof f.data === 'string') c.audioFileBase64 = f.data;
    }
  } else if (endpoint === 'rerank') {
    if (typeof body.query === 'string') c.rerankQuery = body.query;
    const docs = body.documents;
    if (Array.isArray(docs) && docs.every((d) => typeof d === 'string')) c.rerankDocuments = docs.join('\n');
    c.rerankTopN = numberText(body.top_n);
  } else if (endpoint === 'decisions') {
    const state = body.state;
    if (typeof state === 'string') c.decisionState = state;
    else if (state !== undefined) c.decisionState = JSON.stringify(state, null, 2);
    if (body.questions !== undefined) c.decisionQuestions = JSON.stringify(body.questions, null, 2);
  } else {
    const chat = endpoint as ChatEndpoint;
    const turns: Turn[] = [];
    let ok = true;
    const take = (role: unknown, content: unknown) => {
      const t = parseContent(content, chat);
      if (!t.ok) ok = false;
      const role2 = typeof role === 'string' ? role : '';
      if (role2 === 'system' || role2 === 'developer') {
        // The form's system box is text only; media there is not representable.
        if (t.attachments.length > 0) ok = false;
        c.system = t.text;
      } else if (role2 === 'user' || role2 === 'assistant')
        turns.push({ role: role2, text: t.text, attachments: t.attachments });
      else ok = false;
    };
    if (endpoint === 'responses') {
      if (typeof body.instructions === 'string') c.system = body.instructions;
      else if (body.instructions !== undefined) {
        const t = parseContent(body.instructions, chat);
        if (t.ok && t.attachments.length === 0) c.system = t.text;
        else ok = false;
      }
      if (typeof body.input === 'string') turns.push({ role: 'user', text: body.input, attachments: [] });
      else if (Array.isArray(body.input))
        for (const item of body.input) {
          if (isObject(item) && (item.type === undefined || item.type === 'message'))
            take(item.role, item.content);
          else ok = false;
        }
      c.maxTokens = numberText(body.max_output_tokens);
    } else {
      if (endpoint === 'messages') {
        if (typeof body.system === 'string') c.system = body.system;
        else if (body.system !== undefined) {
          const t = parseContent(body.system, chat);
          if (t.ok && t.attachments.length === 0) c.system = t.text;
          else ok = false;
        }
      }
      if (Array.isArray(body.messages))
        for (const m of body.messages) {
          if (isObject(m) && m.tool_calls === undefined) take(m.role, m.content);
          else ok = false;
        }
      c.maxTokens = numberText(body.max_tokens ?? body.max_completion_tokens);
      const stop = endpoint === 'messages' ? body.stop_sequences : body.stop;
      if (typeof stop === 'string') c.stop = stop;
      else if (Array.isArray(stop)) c.stop = stop.filter((s) => typeof s === 'string').join('\n');
    }
    if (turns.length) c.turns = turns;
    c.temperature = numberText(body.temperature);
    c.topP = numberText(body.top_p);
    if (typeof body.stream === 'boolean') c.stream = body.stream;
    if (!ok) return { composer: c, exact: false };
  }
  const {
    stream: _stream,
    stream_options: _streamOptions,
    [PLAYGROUND_FILE]: _playgroundFile,
    ...rest
  } = body;
  return { composer: c, exact: sameJson(buildBody(c), rest) };
}

/** Whether two JSON values are equal, member order aside. */
export function sameJson(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((v, i) => sameJson(v, b[i]));
  }
  if (isObject(a) && isObject(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => k in b && sameJson(a[k], b[k]));
  }
  return a === b;
}

/** A JSON object typed into the raw editor, or the reason it cannot be sent. */
export function parseObject(textValue: string): { body: Json } | { error: string } {
  try {
    const v: unknown = JSON.parse(textValue);
    return isObject(v) ? { body: v } : { error: 'The body must be a JSON object.' };
  } catch (e) {
    return { error: `This isn't valid JSON: ${e instanceof Error ? e.message : 'it does not parse'}.` };
  }
}

/** One server-sent event as the gateway relays it. */
export interface StreamEvent {
  event?: string;
  data: unknown;
}

export interface Usage {
  input: number | null;
  output: number | null;
}

/** An answer assembled so far: its text, why it stopped, the usage it reported, or its error. */
export interface Assembled {
  text: string;
  finish: string | null;
  usage: Usage;
  error: string | null;
  /** Embeddings: how many vectors and their length. */
  vectors: { count: number; dimensions: number; sample: number[] } | null;
  /** Rerank: hit count */
  rerankHits: number | null;
}

export function emptyAssembled(): Assembled {
  return {
    text: '',
    finish: null,
    usage: { input: null, output: null },
    error: null,
    vectors: null,
    rerankHits: null,
  };
}

function int(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function usageOf(u: unknown): Usage | null {
  if (!isObject(u)) return null;
  return {
    input: int(u.prompt_tokens) ?? int(u.input_tokens),
    output: int(u.completion_tokens) ?? int(u.output_tokens),
  };
}

function mergeUsage(into: Usage, u: Usage | null): void {
  if (!u) return;
  if (u.input !== null) into.input = u.input;
  if (u.output !== null) into.output = u.output;
}

function errorText(v: unknown): string | null {
  if (!isObject(v)) return null;
  const e = isObject(v.error) ? v.error : null;
  if (!e) return null;
  return typeof e.message === 'string' ? e.message : JSON.stringify(e);
}

/** Adds one event of any dialect's stream to an answer. */
export function addEvent(a: Assembled, e: StreamEvent): Assembled {
  const d = e.data;
  if (!isObject(d)) return a;
  const next: Assembled = { ...a, usage: { ...a.usage } };
  const err = errorText(d);
  if (err) next.error = err;
  if (Array.isArray(d.choices)) {
    for (const choice of d.choices) {
      if (!isObject(choice)) continue;
      const delta = isObject(choice.delta) ? choice.delta : null;
      if (delta && typeof delta.content === 'string') next.text += delta.content;
      if (typeof choice.finish_reason === 'string') next.finish = choice.finish_reason;
    }
    mergeUsage(next.usage, usageOf(d.usage));
    return next;
  }
  switch (d.type) {
    case 'message_start':
      mergeUsage(next.usage, isObject(d.message) ? usageOf(d.message.usage) : null);
      break;
    case 'content_block_delta':
      if (isObject(d.delta) && typeof d.delta.text === 'string') next.text += d.delta.text;
      break;
    case 'message_delta':
      if (isObject(d.delta) && typeof d.delta.stop_reason === 'string') next.finish = d.delta.stop_reason;
      mergeUsage(next.usage, { input: null, output: isObject(d.usage) ? int(d.usage.output_tokens) : null });
      break;
    case 'response.output_text.delta':
      if (typeof d.delta === 'string') next.text += d.delta;
      break;
    case 'response.completed':
    case 'response.incomplete':
    case 'response.failed':
      if (isObject(d.response)) {
        mergeUsage(next.usage, usageOf(d.response.usage));
        if (typeof d.response.status === 'string') next.finish = d.response.status;
        const fail = errorText(d.response);
        if (fail) next.error = fail;
      }
      break;
    default:
      break;
  }
  return next;
}

/** An answer that came whole: chat, Messages or Responses text, embeddings, or an error envelope. */
export function assembleBody(body: unknown, answerText: (body: unknown) => string): Assembled {
  const a = emptyAssembled();
  if (!isObject(body)) {
    if (typeof body === 'string') a.text = body;
    return a;
  }
  a.error = errorText(body);
  mergeUsage(a.usage, usageOf(body.usage));
  if (Array.isArray(body.data) && body.data.every((d) => isObject(d) && Array.isArray(d.embedding))) {
    const first = (body.data[0] as Json | undefined)?.embedding as unknown[] | undefined;
    a.vectors = {
      count: body.data.length,
      dimensions: first?.length ?? 0,
      sample: (first ?? []).slice(0, 6).filter((v): v is number => typeof v === 'number'),
    };
    return a;
  }
  if (isObject(body.answers)) {
    a.text = JSON.stringify(body.answers, null, 2);
    return a;
  }
  if (Array.isArray(body.results)) a.rerankHits = body.results.length;
  else if (Array.isArray(body.data)) a.rerankHits = body.data.length;
  if (typeof body.text === 'string' && !a.text) a.text = body.text;
  if (!a.error) a.text = answerText(body);
  if (Array.isArray(body.choices)) {
    const c: unknown = body.choices[0];
    if (isObject(c) && typeof c.finish_reason === 'string') a.finish = c.finish_reason;
  } else if (typeof body.stop_reason === 'string') a.finish = body.stop_reason;
  else if (typeof body.status === 'string') a.finish = body.status;
  return a;
}

/**
 * Splits text read from an event stream into complete events, returning them and the unfinished
 * tail to keep for the next read.
 */
export function splitEvents(buffer: string): { events: StreamEvent[]; rest: string } {
  const normalised = buffer.replace(/\r\n/g, '\n');
  const blocks = normalised.split('\n\n');
  const rest = blocks.pop() ?? '';
  const events: StreamEvent[] = [];
  for (const block of blocks) {
    let event: string | undefined;
    const data: string[] = [];
    for (const line of block.split('\n')) {
      if (line.startsWith('event:')) event = line.slice(6).trim();
      else if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
    }
    if (data.length === 0) continue;
    const joined = data.join('\n');
    let parsed: unknown = joined;
    try {
      parsed = JSON.parse(joined);
    } catch {
      parsed = joined;
    }
    events.push(event === undefined ? { data: parsed } : { event, data: parsed });
  }
  return { events, rest };
}
