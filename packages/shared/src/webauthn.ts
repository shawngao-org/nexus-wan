export interface SerializedRegistrationCredential {
  id: string;
  rawId: string;
  type: string;
  response: {
    clientDataJSON: string;
    attestationObject: string;
    transports: string[];
  };
}

export interface SerializedAssertionCredential {
  id: string;
  rawId: string;
  type: string;
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle: string;
  };
}

interface MinimalAttestationCredential {
  id: string;
  rawId: ArrayBuffer;
  type: string;
  response: {
    clientDataJSON: ArrayBuffer;
    attestationObject: ArrayBuffer;
    getTransports?: () => string[];
  };
}

interface MinimalAssertionCredential {
  id: string;
  rawId: ArrayBuffer;
  type: string;
  response: {
    clientDataJSON: ArrayBuffer;
    authenticatorData: ArrayBuffer;
    signature: ArrayBuffer;
    userHandle: ArrayBuffer | null;
  };
}

interface BrowserWebAuthnRuntime {
  isSecureContext?: boolean;
  location?: { hostname?: string };
  PublicKeyCredential?: unknown;
  navigator?: {
    credentials?: {
      create: (opts: { publicKey: Record<string, unknown> }) => Promise<MinimalAttestationCredential | null>;
      get: (opts: { publicKey: Record<string, unknown> }) => Promise<MinimalAssertionCredential | null>;
    };
  };
}

function getBrowserRuntime(): BrowserWebAuthnRuntime {
  return globalThis as unknown as BrowserWebAuthnRuntime;
}

export function base64UrlToArrayBuffer(input: string): ArrayBuffer {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const buf = new ArrayBuffer(binary.length);
  const view = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i += 1) {
    view[i] = binary.charCodeAt(i);
  }
  return buf;
}

export function arrayBufferToBase64Url(buf: ArrayBuffer | null | undefined): string {
  if (!buf) return '';
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function isRawIPHostname(hostname: string): boolean {
  const trimmed = hostname.trim();
  if (!trimmed) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) return true;
  if (trimmed.includes(':') || (trimmed.startsWith('[') && trimmed.endsWith(']'))) return true;
  return false;
}

export function getPasskeyUnavailableReason(): string | null {
  const rt = getBrowserRuntime();
  if (!rt.location || !rt.navigator) {
    return '当前环境不支持通行密钥';
  }
  const hostname = rt.location.hostname || '';
  if (isRawIPHostname(hostname)) {
    return '需通过域名或 localhost 访问面板方可使用通行密钥';
  }
  if (!rt.isSecureContext) {
    return '需通过 HTTPS 或 localhost 访问面板方可使用通行密钥';
  }
  if (!rt.PublicKeyCredential || !rt.navigator.credentials) {
    return '当前浏览器不支持通行密钥';
  }
  return null;
}

export function isPasskeySupportedInBrowser(): boolean {
  return getPasskeyUnavailableReason() === null;
}

function normalizeWebAuthnError(err: unknown, fallbackMessage: string): Error {
  if (err && typeof err === 'object' && 'name' in err) {
    const errName = String((err as { name?: unknown }).name || '');
    if (errName === 'NotAllowedError' || errName === 'AbortError') {
      return new Error('已取消通行密钥验证');
    }
    if (errName === 'InvalidStateError') {
      return new Error('当前设备已绑定过该通行密钥');
    }
    if (errName === 'SecurityError') {
      return new Error('当前访问域名不符合浏览器通行密钥安全要求');
    }
  }
  if (err instanceof Error && err.message) {
    return err;
  }
  return new Error(fallbackMessage);
}

export async function createBrowserPasskeyCredential(
  serverPublicKey: Record<string, unknown>,
): Promise<SerializedRegistrationCredential> {
  const reason = getPasskeyUnavailableReason();
  if (reason) {
    throw new Error(reason);
  }
  const credsApi = getBrowserRuntime().navigator?.credentials;
  if (!credsApi) {
    throw new Error('当前浏览器不支持通行密钥');
  }

  const userObj = (serverPublicKey.user || {}) as Record<string, unknown>;
  const rawExclude = Array.isArray(serverPublicKey.excludeCredentials)
    ? (serverPublicKey.excludeCredentials as Array<Record<string, unknown>>)
    : [];

  const publicKey: Record<string, unknown> = {
    challenge: base64UrlToArrayBuffer(String(serverPublicKey.challenge || '')),
    rp: serverPublicKey.rp,
    user: {
      id: base64UrlToArrayBuffer(String(userObj.id || '')),
      name: String(userObj.name || ''),
      displayName: String(userObj.displayName || userObj.name || ''),
    },
    pubKeyCredParams: serverPublicKey.pubKeyCredParams || [],
    timeout: typeof serverPublicKey.timeout === 'number' ? serverPublicKey.timeout : 60000,
    attestation: serverPublicKey.attestation || 'none',
    authenticatorSelection: serverPublicKey.authenticatorSelection,
    excludeCredentials: rawExclude.map((item) => ({
      type: 'public-key',
      id: base64UrlToArrayBuffer(String(item.id || '')),
      transports: Array.isArray(item.transports) ? item.transports : undefined,
    })),
  };

  try {
    const created = await credsApi.create({ publicKey });
    if (!created) {
      throw new Error('未获取到通行密钥凭证');
    }
    return {
      id: created.id,
      rawId: arrayBufferToBase64Url(created.rawId),
      type: created.type,
      response: {
        clientDataJSON: arrayBufferToBase64Url(created.response.clientDataJSON),
        attestationObject: arrayBufferToBase64Url(created.response.attestationObject),
        transports:
          typeof created.response.getTransports === 'function'
            ? created.response.getTransports()
            : [],
      },
    };
  } catch (err) {
    throw normalizeWebAuthnError(err, '创建通行密钥失败');
  }
}

export async function getBrowserPasskeyAssertion(
  serverPublicKey: Record<string, unknown>,
): Promise<SerializedAssertionCredential> {
  const reason = getPasskeyUnavailableReason();
  if (reason) {
    throw new Error(reason);
  }
  const credsApi = getBrowserRuntime().navigator?.credentials;
  if (!credsApi) {
    throw new Error('当前浏览器不支持通行密钥');
  }

  const rawAllow = Array.isArray(serverPublicKey.allowCredentials)
    ? (serverPublicKey.allowCredentials as Array<Record<string, unknown>>)
    : undefined;

  const publicKey: Record<string, unknown> = {
    challenge: base64UrlToArrayBuffer(String(serverPublicKey.challenge || '')),
    rpId: typeof serverPublicKey.rpId === 'string' ? serverPublicKey.rpId : undefined,
    timeout: typeof serverPublicKey.timeout === 'number' ? serverPublicKey.timeout : 60000,
    userVerification: serverPublicKey.userVerification || 'preferred',
    allowCredentials: rawAllow?.map((item) => ({
      type: 'public-key',
      id: base64UrlToArrayBuffer(String(item.id || '')),
      transports: Array.isArray(item.transports) ? item.transports : undefined,
    })),
  };

  try {
    const cred = await credsApi.get({ publicKey });
    if (!cred) {
      throw new Error('未获取到通行密钥签名');
    }
    return {
      id: cred.id,
      rawId: arrayBufferToBase64Url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: arrayBufferToBase64Url(cred.response.clientDataJSON),
        authenticatorData: arrayBufferToBase64Url(cred.response.authenticatorData),
        signature: arrayBufferToBase64Url(cred.response.signature),
        userHandle: arrayBufferToBase64Url(cred.response.userHandle),
      },
    };
  } catch (err) {
    throw normalizeWebAuthnError(err, '通行密钥登录失败');
  }
}
