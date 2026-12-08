import { beforeEach, describe, expect, it, vi } from 'vitest';

const invoke = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invoke(...args),
}));

import { agent } from './agent';
import type { LoginRequest } from '$lib/types/generated/LoginRequest';
import type { LoginResult } from '$lib/types/generated/LoginResult';

const LOGIN_REQUEST: LoginRequest = {
  email: 'user@example.com',
  password: 'master-password',
  server: 'https://vault.example.com',
  apikey: false,
  client_id: null,
  client_secret: null,
  pin: '1234',
  two_factor_provider: null,
  two_factor_code: null,
  two_factor_token: null,
  send_email_code: false,
  danger_accept_invalid_certs: null,
};

const LOGIN_RESULT: LoginResult = {
  status: 'logged_in',
  user: 'user@example.com',
  two_factor_required: false,
  providers: [],
  two_factor_token: null,
  email_sent: false,
};

describe('agent gateway', () => {
  beforeEach(() => {
    invoke.mockReset();
  });

  it('mapea agent.login al comando login con { request }', async () => {
    invoke.mockResolvedValueOnce(LOGIN_RESULT);

    const result = await agent.login(LOGIN_REQUEST);

    expect(invoke).toHaveBeenCalledTimes(1);
    expect(invoke).toHaveBeenCalledWith('login', { request: LOGIN_REQUEST });
    expect(result).toEqual(LOGIN_RESULT);
  });

  it('mapea agent.unlock al comando unlock_vault con { pin }', async () => {
    invoke.mockResolvedValueOnce('unlocked');

    await agent.unlock('1234');

    expect(invoke).toHaveBeenCalledWith('unlock_vault', { pin: '1234' });
  });

  it('propaga los errores del comando login', async () => {
    invoke.mockRejectedValueOnce('rate_limit');

    await expect(agent.login(LOGIN_REQUEST)).rejects.toBe('rate_limit');
  });
});
