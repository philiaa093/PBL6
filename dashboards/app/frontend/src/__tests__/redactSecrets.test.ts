import { describe, it, expect } from 'vitest';
import { redactDisplaySecrets, redactSecretString, SECRET_MASK } from '../utils/redactSecrets';

describe('redactSecrets helper', () => {
  it('redacts serialized structured diagnostics before display and preserves numeric usage', () => {
    const diagnostic = JSON.stringify([{ message: JSON.stringify({ password: 'fixture-value', prompt_tokens: 12 }) }]);
    const [record] = JSON.parse(redactSecretString(diagnostic));
    expect(JSON.parse(record.message)).toEqual({ password: SECRET_MASK, prompt_tokens: 12 });
    expect(redactSecretString('failed {"password":"fixture-value","retry":1}')).not.toContain('fixture-value');
    expect(redactSecretString(JSON.stringify(diagnostic))).not.toContain('fixture-value');
    expect(redactSecretString('[INFO] record {"credentials":{"username":"fixture-user"},"retry":1} saved')).not.toContain('fixture-user');
    expect(redactSecretString('session_id="fixture session id"')).not.toContain('fixture session id');
  });

  it('masks secret keys across nested objects and header arrays', () => {
    const input = {
      api_key: 'super-secret-api-key',
      authorization: 'Bearer my-jwt-token',
      password: 'db-password-123',
      nested: {
        csrf_token: 'csrf-abc-123',
        session: 'sess-xyz-999',
        credentials: {
          username: 'lab_admin',
          passwd: 'hidden',
        },
      },
      headers: [
        { name: 'Authorization', value: 'Basic dXNlcjpwYXNz' },
        { name: 'X-Api-Key', value: 'key-123456' },
        { name: 'Content-Type', value: 'application/json' },
      ],
    };

    const redacted = redactDisplaySecrets(input);
    expect(redacted.api_key).toBe(SECRET_MASK);
    expect(redacted.authorization).toBe(SECRET_MASK);
    expect(redacted.password).toBe(SECRET_MASK);
    expect(redacted.nested.csrf_token).toBe(SECRET_MASK);
    expect(redacted.nested.session).toBe(SECRET_MASK);
    expect(redacted.nested.credentials.username).toBe(SECRET_MASK);
    expect(redacted.nested.credentials.passwd).toBe(SECRET_MASK);
    expect(redacted.headers[0]).toEqual({ name: 'Authorization', value: SECRET_MASK });
    expect(redacted.headers[1]).toEqual({ name: 'X-Api-Key', value: SECRET_MASK });
    expect(redacted.headers[2]).toEqual({ name: 'Content-Type', value: 'application/json' });
  });

  it('masks secret patterns in raw strings (sk-, tok_, Bearer, Basic, ApiKey, JWT, Cookie, Set-Cookie, sessionid)', () => {
    const samples = [
      'key=sk-proj-abc123456789xyz',
      'tok_live_9876543210',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.sig==',
      'Basic YWRtaW46cGFzc3dvcmQ=',
      'ApiKey mySecretApiKeyValue99',
      'Set-Cookie: sessionid=deadbeefcafebabe; HttpOnly',
      'Cookie: csrftoken=abcd1234; sessionid=xyz987',
      'http://admin:s3cr3t@127.0.0.1:8080/login',
    ];

    for (const sample of samples) {
      const out = redactSecretString(sample);
      expect(out).toContain(SECRET_MASK);
      expect(out).not.toContain('sk-proj-abc123456789xyz');
      expect(out).not.toContain('tok_live_9876543210');
      expect(out).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
      expect(out).not.toContain('YWRtaW46cGFzc3dvcmQ=');
      expect(out).not.toContain('mySecretApiKeyValue99');
      expect(out).not.toContain('deadbeefcafebabe');
      expect(out).not.toContain('s3cr3t');
    }
  });

  it('masks camelCase secret keys and camelCase query params while preserving numeric token counts and correlation IDs', () => {
    const input = {
      accessToken: 'plainCamelAccessSecret123',
      refreshToken: 'plainCamelRefreshSecret456',
      apiKey: 'plainCamelApiKey789',
      clientSecret: 'plainCamelClientSecret000',
      csrfToken: 'plainCamelCsrf111',
      nested: {
        privateKey: 'pem-body',
        authHeader: 'Bearer custom',
      },
      targetUrl: 'https://adminUser:topSecretPass99@internal.lab:8443/api?accessToken=qsSecret1&apiKey=qsSecret2',
      toolCallId: 'CALL-001',
      usage: {
        promptTokens: 200,
        completionTokens: 50,
        totalTokens: 250,
      },
    };

    const redacted = redactDisplaySecrets(input);
    expect(redacted.accessToken).toBe(SECRET_MASK);
    expect(redacted.refreshToken).toBe(SECRET_MASK);
    expect(redacted.apiKey).toBe(SECRET_MASK);
    expect(redacted.clientSecret).toBe(SECRET_MASK);
    expect(redacted.csrfToken).toBe(SECRET_MASK);
    expect(redacted.nested.privateKey).toBe(SECRET_MASK);
    expect(redacted.nested.authHeader).toBe(SECRET_MASK);
    expect(redacted.targetUrl).not.toContain('topSecretPass99');
    expect(redacted.targetUrl).not.toContain('adminUser');
    expect(redacted.targetUrl).not.toContain('qsSecret1');
    expect(redacted.targetUrl).not.toContain('qsSecret2');
    expect(redacted.targetUrl).toContain(SECRET_MASK);
    expect(redacted.toolCallId).toBe('CALL-001');
    expect(redacted.usage).toEqual({
      promptTokens: 200,
      completionTokens: 50,
      totalTokens: 250,
    });
  });

  it('preserves numeric LLM token counters and correlation IDs', () => {
    const input = {
      run_id: 'RUN-DASH-001',
      agent_id: 'llm-planner',
      step_id: 'STEP-001',
      tool_call_id: 'CALL-001',
      evidence_id: 'EVD-001',
      finding_id: 'FIND-001',
      usage: {
        prompt_tokens: 1250,
        completion_tokens: 340,
        total_tokens: 1590,
        input_tokens: 1250,
        output_tokens: 340,
        max_tokens: 4096,
        cached_tokens: 128,
        reasoning_tokens: 64,
      },
    };

    const redacted = redactDisplaySecrets(input);
    expect(redacted).toEqual(input);
  });

  it('masks general camelCase/hyphenated secret query params while preserving non-secret query params', () => {
    const url =
      'https://internal.lab/cb?q=1&page=2&prompt_tokens=10&id=123&authToken=secAuthTok1&x-api-key=secXApi2&privateKey=secPriv3&idToken=secId4&sessionToken=secSess5';
    const out = redactSecretString(url);

    expect(out).not.toContain('secAuthTok1');
    expect(out).not.toContain('secXApi2');
    expect(out).not.toContain('secPriv3');
    expect(out).not.toContain('secId4');
    expect(out).not.toContain('secSess5');
    expect(out).toContain(`authToken=${SECRET_MASK}`);
    expect(out).toContain(`x-api-key=${SECRET_MASK}`);
    expect(out).toContain(`privateKey=${SECRET_MASK}`);
    expect(out).toContain(`idToken=${SECRET_MASK}`);
    expect(out).toContain(`sessionToken=${SECRET_MASK}`);
    expect(out).toContain('?q=1');
    expect(out).toContain('&page=2');
    expect(out).toContain('&prompt_tokens=10');
    expect(out).toContain('&id=123');
  });

  it('masks inline non-URL secret assignments (x-api-key=, authToken=, privateKey=, idToken=, sessionToken=) while preserving non-secret pairs', () => {
    const raw =
      'debug x-api-key=inlineXApiSecret1 authToken=inlineAuthTok2 privateKey=inlinePrivKey3 idToken=inlineIdTok4 sessionToken=inlineSessTok5 q=1 prompt_tokens=10 status=RUNNING';
    const out = redactSecretString(raw);

    expect(out).not.toContain('inlineXApiSecret1');
    expect(out).not.toContain('inlineAuthTok2');
    expect(out).not.toContain('inlinePrivKey3');
    expect(out).not.toContain('inlineIdTok4');
    expect(out).not.toContain('inlineSessTok5');
    expect(out).toContain(`x-api-key=${SECRET_MASK}`);
    expect(out).toContain(`authToken=${SECRET_MASK}`);
    expect(out).toContain(`privateKey=${SECRET_MASK}`);
    expect(out).toContain(`idToken=${SECRET_MASK}`);
    expect(out).toContain(`sessionToken=${SECRET_MASK}`);
    expect(out).toContain('q=1');
    expect(out).toContain('prompt_tokens=10');
    expect(out).toContain('status=RUNNING');
  });
});
