import { AiClient, AiError } from './types';

/** Anthropic Messages API client. The key comes from the environment only and is never logged or echoed. */
export class AnthropicClient implements AiClient {
  constructor(
    private readonly apiKey: string,
    readonly model: string,
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly timeoutMs = 90_000,
    private readonly maxAttempts = 2
  ) {}

  async complete(system: string, user: string): Promise<string> {
    let last: AiError | null = null;
    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      try {
        return await this.once(system, user);
      } catch (e) {
        last = e instanceof AiError ? e : new AiError('unexpected error', false);
        if (!last.retryable) break;
        await new Promise((r) => setTimeout(r, 1500 * attempt));
      }
    }
    throw last ?? new AiError('request failed');
  }

  private async once(system: string, user: string): Promise<string> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      let res: Response;
      try {
        res = await this.fetchImpl('https://api.anthropic.com/v1/messages', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-api-key': this.apiKey, 'anthropic-version': '2023-06-01' },
          body: JSON.stringify({ model: this.model, max_tokens: 4096, system, messages: [{ role: 'user', content: user }] }),
          signal: controller.signal,
        });
      } catch {
        throw new AiError(controller.signal.aborted ? 'the request timed out' : 'network error', true);
      }
      if (res.status === 401 || res.status === 403) throw new AiError('the API key was rejected', false);
      if (res.status === 429 || res.status >= 500) throw new AiError(`the service returned HTTP ${res.status}`, true);
      if (!res.ok) throw new AiError(`the service returned HTTP ${res.status}`, false);
      const body = (await res.json()) as { content?: Array<{ type?: string; text?: string }> };
      const text = (body.content ?? []).filter((c) => c.type === 'text' && typeof c.text === 'string').map((c) => c.text).join('');
      if (!text) throw new AiError('the response was empty', false);
      return text;
    } finally {
      clearTimeout(timer);
    }
  }
}
