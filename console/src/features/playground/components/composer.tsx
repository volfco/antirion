'use client';

import { useState, type KeyboardEvent } from 'react';

import { Button, IconButton } from '@/components/ui/button';
import { Switch } from '@/components/ui/choice';
import { Field, FileButton, NumberInput, Segmented, Textarea } from '@/components/ui/form';
import { Icon } from '@/components/ui/icon';
import { cn } from '@/lib/cn';

import { endpointUsesChatForm, newTurn } from '../body';
import type { Composer, Role, Turn } from '../body';
import {
  ATTACH_ACCEPT,
  ATTACH_ACCEPT_NO_AUDIO,
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENT_TOTAL_BYTES,
  attachmentsBytes,
  formatBytes,
  readAttachment,
  type Attachment,
} from '../attachments';

type Errors = Partial<Record<keyof Composer, string>>;

const ROLE_LABEL: Record<Role, string> = { user: 'User', assistant: 'Assistant' };

const KIND_ICON = { image: 'image', document: 'file', audio: 'music' } as const;

/** One message of the conversation: its role, its text and attachments, and remove. */
function TurnField({
  turn,
  index,
  onChange,
  onRemove,
  onSubmit,
  remainingBytes,
  allowAudio,
}: {
  turn: Turn;
  index: number;
  onChange: (turn: Turn) => void;
  onRemove: (() => void) | null;
  onSubmit: () => void;
  /** How many attachment bytes the whole request has left, counting this turn. */
  remainingBytes: number;
  allowAudio: boolean;
}) {
  const id = `turn-${index}`;
  const [attachError, setAttachError] = useState<string | null>(null);

  const pick = (picked: File[]) => {
    if (picked.length === 0) return;
    void (async () => {
      let budget = remainingBytes;
      const added: Attachment[] = [];
      const problems: string[] = [];
      for (const file of picked) {
        try {
          const att = await readAttachment(file);
          if (!allowAudio && att.kind === 'audio') {
            problems.push(`“${att.name}”: audio attachments need the Chat endpoint.`);
            continue;
          }
          if (att.size > budget) {
            problems.push(
              `“${att.name}” needs ${formatBytes(att.size)}; only ${formatBytes(budget)} of the ${formatBytes(MAX_ATTACHMENT_TOTAL_BYTES)} request budget is left.`,
            );
            continue;
          }
          budget -= att.size;
          added.push(att);
        } catch (error) {
          problems.push(error instanceof Error ? error.message : String(error));
        }
      }
      if (added.length > 0) onChange({ ...turn, attachments: [...turn.attachments, ...added] });
      setAttachError(problems.length > 0 ? problems.join(' ') : null);
    })();
  };

  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center justify-between gap-2">
        <Segmented
          label={`Role of message ${index + 1}`}
          value={turn.role}
          onChange={(role) => onChange({ ...turn, role })}
          options={(['user', 'assistant'] as const).map((r) => ({ value: r, label: ROLE_LABEL[r] }))}
        />
        <div className="flex items-center gap-1">
          <FileButton
            accept={allowAudio ? ATTACH_ACCEPT : ATTACH_ACCEPT_NO_AUDIO}
            multiple
            onFiles={pick}
            icon="paperclip"
            variant="ghost"
            size="sm"
            aria-label={`Attach a file to message ${index + 1} (images, PDF, text${allowAudio ? ', WAV/MP3 audio' : ''}; up to ${formatBytes(MAX_ATTACHMENT_BYTES)} each)`}
          />
          {onRemove ? (
            <IconButton icon="x" label={`Remove message ${index + 1}`} onClick={onRemove} size={14} />
          ) : null}
        </div>
      </div>
      <Textarea
        id={id}
        aria-label={`${ROLE_LABEL[turn.role]} message ${index + 1}`}
        rows={turn.role === 'user' ? 4 : 3}
        value={turn.text}
        placeholder={turn.role === 'user' ? 'Write a message' : 'What the assistant said'}
        onChange={(e) => onChange({ ...turn, text: e.target.value })}
        onKeyDown={(e) => {
          if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
            e.preventDefault();
            onSubmit();
          }
        }}
      />
      {turn.attachments.length > 0 ? (
        <ul className="flex flex-wrap gap-1.5">
          {turn.attachments.map((a) => (
            <li
              key={a.id}
              className="flex max-w-full items-center gap-1.5 rounded-control border border-line bg-raised py-1 pr-1 pl-2 text-caption text-fg"
            >
              <Icon name={KIND_ICON[a.kind]} size={12} className="shrink-0 text-muted" />
              <span className="max-w-56 truncate">{a.name}</span>
              <span className="shrink-0 text-muted">{formatBytes(a.size)}</span>
              <button
                type="button"
                className="rounded-control p-0.5 text-muted hover:bg-hover hover:text-fg"
                aria-label={`Remove ${a.name}`}
                onClick={() =>
                  onChange({ ...turn, attachments: turn.attachments.filter((x) => x.id !== a.id) })
                }
              >
                <Icon name="x" size={12} />
              </button>
            </li>
          ))}
        </ul>
      ) : null}
      {attachError ? (
        <p role="alert" className="flex items-start gap-1.5 text-caption text-error">
          <Icon name="alertCircle" size={14} className="mt-px shrink-0" />
          {attachError}
        </p>
      ) : null}
    </div>
  );
}

/** The form for a chat, Responses, Messages or embeddings request. */
export function ComposerForm({
  value,
  onChange,
  errors,
  onSubmit,
}: {
  value: Composer;
  onChange: (next: Composer) => void;
  errors: Errors;
  onSubmit: () => void;
}) {
  const set = <K extends keyof Composer>(key: K, v: Composer[K]) => onChange({ ...value, [key]: v });
  const submitOnModEnter = (e: KeyboardEvent) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      onSubmit();
    }
  };
  if (value.endpoint === 'embeddings') {
    return (
      <Field label="Input" hint="One text per line; each gets its own vector." error={errors.input}>
        <Textarea
          rows={6}
          value={value.input}
          placeholder="Text to embed"
          onChange={(e) => set('input', e.target.value)}
          onKeyDown={submitOnModEnter}
        />
      </Field>
    );
  }
  if (value.endpoint === 'speech') {
    return (
      <div className="flex flex-col gap-4">
        <Field label="Text to speak" error={errors.speechInput}>
          <Textarea
            rows={4}
            value={value.speechInput}
            placeholder="Write the line you want synthesised"
            onChange={(e) => set('speechInput', e.target.value)}
            onKeyDown={submitOnModEnter}
          />
        </Field>
        <Field
          label="Voice"
          hint="Provider voice id (e.g. alloy or a Cloudflare speaker)."
          error={errors.voice}
        >
          <input
            className="mono bg-surface w-full rounded-control border border-line px-3 py-2 text-ui text-fg"
            value={value.voice}
            onChange={(e) => set('voice', e.target.value)}
          />
        </Field>
        <Field
          label="Reference audio"
          optional
          hint="Optional clip for voice-cloning style models (sent as reference_audio in the JSON body)."
        >
          <div>
            <FileButton
              accept="audio/*"
              variant="secondary"
              size="sm"
              onFile={(file) => {
                const reader = new FileReader();
                reader.onload = () => {
                  const raw = typeof reader.result === 'string' ? reader.result : '';
                  const base64 = raw.includes(',') ? (raw.split(',')[1] ?? '') : raw;
                  onChange({ ...value, speechRefFileName: file.name, speechRefFileBase64: base64 });
                };
                reader.readAsDataURL(file);
              }}
            >
              Choose a file
            </FileButton>
            {value.speechRefFileName ? (
              <p className="mt-1.5 text-caption text-muted">
                Selected <span className="mono text-fg">{value.speechRefFileName}</span>
              </p>
            ) : null}
          </div>
        </Field>
      </div>
    );
  }
  if (value.endpoint === 'transcriptions') {
    return (
      <Field
        label="Audio file"
        hint="Sent as multipart/form-data through the gateway."
        error={errors.audioFileBase64}
      >
        <div>
          <FileButton
            accept="audio/*,video/*"
            variant="secondary"
            size="sm"
            onFile={(file) => {
              const reader = new FileReader();
              reader.onload = () => {
                const raw = typeof reader.result === 'string' ? reader.result : '';
                const base64 = raw.includes(',') ? (raw.split(',')[1] ?? '') : raw;
                onChange({ ...value, audioFileName: file.name, audioFileBase64: base64 });
              };
              reader.readAsDataURL(file);
            }}
          >
            Choose a file
          </FileButton>
          {value.audioFileName ? (
            <p className="mt-1.5 text-caption text-muted">
              Selected <span className="mono text-fg">{value.audioFileName}</span>
            </p>
          ) : null}
        </div>
      </Field>
    );
  }
  if (value.endpoint === 'rerank') {
    return (
      <div className="flex flex-col gap-4">
        <Field label="Query" error={errors.rerankQuery}>
          <Textarea
            rows={2}
            value={value.rerankQuery}
            placeholder="What should the documents be ranked against?"
            onChange={(e) => set('rerankQuery', e.target.value)}
            onKeyDown={submitOnModEnter}
          />
        </Field>
        <Field label="Documents" hint="One passage per line." error={errors.rerankDocuments}>
          <Textarea
            rows={6}
            value={value.rerankDocuments}
            placeholder="First document&#10;Second document"
            onChange={(e) => set('rerankDocuments', e.target.value)}
          />
        </Field>
        <Field label="Top N" optional hint="How many hits to return.">
          <NumberInput value={value.rerankTopN} onChange={(v) => set('rerankTopN', v)} min={1} step={1} />
        </Field>
      </div>
    );
  }
  if (value.endpoint === 'decisions') {
    return (
      <div className="flex flex-col gap-4">
        <Field
          label="State"
          hint="Plain text or JSON — the situation to evaluate (Clef / System One)."
          error={errors.decisionState}
        >
          <Textarea
            rows={4}
            value={value.decisionState}
            onChange={(e) => set('decisionState', e.target.value)}
            onKeyDown={submitOnModEnter}
          />
        </Field>
        <Field
          label="Questions"
          hint="JSON map of question ids to typed questions."
          error={errors.decisionQuestions}
        >
          <Textarea
            rows={10}
            mono
            value={value.decisionQuestions}
            onChange={(e) => set('decisionQuestions', e.target.value)}
          />
        </Field>
        <p className="text-caption text-muted">
          <span className="mono text-fg">clef-flash</span> goes to Cloudflare via{' '}
          <span className="mono text-fg">POST /v1/decisions</span> (Workers AI run). Local Jev routes use{' '}
          <span className="mono text-fg">POST /v1/systemone</span> automatically.
        </p>
      </div>
    );
  }
  const turns = value.turns;
  const totalBytes = attachmentsBytes(turns);
  const allowAudio = value.endpoint === 'chat_completions';
  return (
    <div className="flex flex-col gap-4">
      <Field label="System instructions" optional>
        <Textarea
          rows={2}
          value={value.system}
          placeholder="How the model should answer"
          onChange={(e) => set('system', e.target.value)}
        />
      </Field>
      <fieldset className="flex flex-col gap-3">
        <legend className="mb-1.5 text-ui font-medium text-fg">Conversation</legend>
        {turns.map((turn, i) => (
          <TurnField
            key={i}
            turn={turn}
            index={i}
            onSubmit={onSubmit}
            allowAudio={allowAudio}
            remainingBytes={MAX_ATTACHMENT_TOTAL_BYTES - (totalBytes - attachmentsBytes([turn]))}
            onChange={(t) =>
              set(
                'turns',
                turns.map((x, j) => (j === i ? t : x)),
              )
            }
            onRemove={
              turns.length > 1
                ? () =>
                    set(
                      'turns',
                      turns.filter((_, j) => j !== i),
                    )
                : null
            }
          />
        ))}
        {errors.turns ? (
          <p role="alert" className="flex items-start gap-1.5 text-caption text-error">
            <Icon name="alertCircle" size={14} className="mt-px shrink-0" />
            {errors.turns}
          </p>
        ) : null}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button
            size="sm"
            variant="ghost"
            icon="plus"
            onClick={() =>
              set('turns', [...turns, newTurn(turns.at(-1)?.role === 'user' ? 'assistant' : 'user')])
            }
          >
            Add message
          </Button>
          <p className="text-caption text-muted">
            Attach images, documents (PDF, text){allowAudio ? ', or WAV/MP3 audio' : ''} with the paperclip —
            up to {formatBytes(MAX_ATTACHMENT_BYTES)} per file, {formatBytes(MAX_ATTACHMENT_TOTAL_BYTES)} per
            request.
          </p>
        </div>
      </fieldset>
    </div>
  );
}

/** Temperature, top P, the answer's cap, stop sequences and streaming. */
export function Parameters({
  value,
  onChange,
  errors,
}: {
  value: Composer;
  onChange: (next: Composer) => void;
  errors: Errors;
}) {
  const set = <K extends keyof Composer>(key: K, v: Composer[K]) => onChange({ ...value, [key]: v });
  if (!endpointUsesChatForm(value.endpoint)) return null;
  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Field label="Temperature" optional error={errors.temperature} hint="0 to 2">
          <NumberInput
            value={value.temperature}
            onChange={(v) => set('temperature', v)}
            min={0}
            max={2}
            step={0.1}
          />
        </Field>
        <Field label="Top P" optional error={errors.topP} hint="0 to 1">
          <NumberInput value={value.topP} onChange={(v) => set('topP', v)} min={0} max={1} step={0.05} />
        </Field>
        <Field
          label="Max output tokens"
          optional={value.endpoint !== 'messages'}
          required={value.endpoint === 'messages'}
          error={errors.maxTokens}
        >
          <NumberInput value={value.maxTokens} onChange={(v) => set('maxTokens', v)} min={1} step={64} />
        </Field>
      </div>
      {value.endpoint !== 'responses' ? (
        <Field label="Stop sequences" optional hint="One per line, up to four." error={errors.stop}>
          <Textarea
            rows={2}
            mono
            value={value.stop}
            onChange={(e) => set('stop', e.target.value)}
            className="min-h-14"
          />
        </Field>
      ) : null}
      <div
        className={cn('flex items-center justify-between gap-3 rounded-control border border-line px-3 py-2')}
      >
        <div className="min-w-0">
          <p className="text-ui font-medium text-fg">Stream the answer</p>
          <p className="text-caption text-muted">Words show as the model writes them.</p>
        </div>
        <Switch
          checked={value.stream}
          onChange={(v) => set('stream', v)}
          label="Stream the answer"
          hideLabel
        />
      </div>
    </div>
  );
}
