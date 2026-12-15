
import { AiClient, AiError } from './types';

/**
 * Groq API client.
 * Uses the OpenAI-compatible Chat Completions API.
 * API keys are read from configuration and never logged.
 */
export class GroqClient implements AiClient {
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
      } catch (error) {
        last =
          error instanceof AiError
            ? error
            : new AiError('unexpected error', false);

        if (!last.retryable) break;

        if (attempt < this.maxAttempts) {
          await new Promise((resolve) =>
            setTimeout(resolve, 1500 * attempt)
          );
        }
      }
    }

    throw last ?? new AiError('request failed');
  }

  private async once(
    system: string,
    user: string
  ): Promise<string> {
    const controller = new AbortController();

    const timer = setTimeout(
      () => controller.abort(),
      this.timeoutMs
    );

    try {
      let response: Response;

      try {
        response = await this.fetchImpl(
          'https://api.groq.com/openai/v1/chat/completions',
          {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              authorization: `Bearer ${this.apiKey}`
            },
            body: JSON.stringify({
              model: this.model,
              temperature: 0.2,
              max_tokens: 4096,
              messages: [
                {
                  role: 'system',
                  content: system
                },
                {
                  role: 'user',
                  content: user
                }
              ]
            }),
            signal: controller.signal
          }
        );
      } catch {
        throw new AiError(
          controller.signal.aborted
            ? 'the request timed out'
            : 'network error',
          true
        );
      }

      if (response.status === 401 || response.status === 403) {
        throw new AiError('the API key was rejected', false);
      }

      if (response.status === 429 || response.status >= 500) {
        throw new AiError(
          `the service returned HTTP ${response.status}`,
          true
        );
      }

      if (!response.ok) {
  const errorText = await response.text();

  let detail = errorText;

  try {
    const parsed = JSON.parse(errorText);
    detail = parsed.error?.message || errorText;
  } catch {
    // Keep the original response text.
  }

  throw new AiError(
    `the service returned HTTP ${response.status}: ${detail}`,
    false
  );
}

      const body = (await response.json()) as {
        choices?: Array<{
          message?: {
            content?: string | null;
          };
        }>;
      };

      const content = body.choices?.[0]?.message?.content;

      if (typeof content !== 'string' || !content.trim()) {
        throw new AiError('the response was empty', false);
      }

      return content;
    } finally {
      clearTimeout(timer);
    }
  }
}
