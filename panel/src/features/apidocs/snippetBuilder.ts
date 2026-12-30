import type { ApiEndpointDoc } from './apiCatalog';

export type CodeLang = 'curl' | 'javascript' | 'python';

export interface ResolvedRequestSpec {
  url: string;
  headers: Record<string, string>;
  bodyText?: string;
}

export function resolveEndpointUrl(
  baseOrigin: string,
  endpoint: ApiEndpointDoc,
  pathValues: Record<string, string>,
  queryValues: Record<string, string>,
): string {
  const cleanOrigin = baseOrigin.replace(/\/$/, '');
  let resolvedPath = endpoint.path;

  for (const param of endpoint.pathParams || []) {
    const val = (pathValues[param.name] || '').trim();
    resolvedPath = resolvedPath.replace(
      `:${param.name}`,
      val ? encodeURIComponent(val) : `<${param.name}>`,
    );
  }

  const qs = new URLSearchParams();
  for (const qp of endpoint.queryParams || []) {
    const val = (queryValues[qp.name] || '').trim();
    if (val) {
      qs.set(qp.name, val);
    }
  }

  const queryStr = qs.toString();
  return `${cleanOrigin}${resolvedPath}${queryStr ? `?${queryStr}` : ''}`;
}

export function buildExampleAuthHeaders(
  endpoint: ApiEndpointDoc,
  customApiToken: string,
  customDeviceToken: string,
): Record<string, string> {
  const headers: Record<string, string> = {};
  if (endpoint.auth === 'user_or_token') {
    const tok = customApiToken.trim() || 'admin!automation=nxwt_your_api_token_secret';
    headers['Authorization'] = tok.startsWith('NexusWANAPIToken=')
      ? tok
      : `NexusWANAPIToken=${tok}`;
  } else if (endpoint.auth === 'jwt_only') {
    headers['Authorization'] = 'Bearer <your_jwt_access_token>';
  } else if (endpoint.auth === 'device_token') {
    headers['X-Device-Token'] = customDeviceToken.trim() || 'nxwd_your_device_token';
  }
  return headers;
}

export function generateCodeSnippet(
  lang: CodeLang,
  endpoint: ApiEndpointDoc,
  baseOrigin: string,
  pathValues: Record<string, string>,
  queryValues: Record<string, string>,
  customApiToken: string,
  customDeviceToken: string,
  overrideBodyText?: string,
): string {
  const url = resolveEndpointUrl(baseOrigin, endpoint, pathValues, queryValues);
  const authHeaders = buildExampleAuthHeaders(endpoint, customApiToken, customDeviceToken);
  const hasBody =
    endpoint.method !== 'GET' &&
    endpoint.method !== 'DELETE' &&
    (overrideBodyText !== undefined
      ? overrideBodyText.trim().length > 0
      : endpoint.requestExample !== undefined);

  const bodyJson = hasBody
    ? (overrideBodyText?.trim() || JSON.stringify(endpoint.requestExample ?? {}, null, 2))
    : undefined;

  if (lang === 'curl') {
    if (endpoint.isStream && endpoint.path === '/api/v1/events/stream') {
      const authFlag = authHeaders['Authorization']
        ? ` \\\n  -H 'Authorization: ${authHeaders['Authorization']}'`
        : '';
      return `curl -N '${url}'${authFlag}`;
    }

    const lines: string[] = [`curl -X ${endpoint.method} '${url}'`];
    for (const [k, v] of Object.entries(authHeaders)) {
      lines.push(`  -H '${k}: ${v}'`);
    }
    if (bodyJson) {
      lines.push(`  -H 'Content-Type: application/json'`);
      const escaped = bodyJson.replace(/'/g, `'\\''`);
      lines.push(`  -d '${escaped}'`);
    }
    return lines.join(' \\\n');
  }

  if (lang === 'javascript') {
    const hdrs: Record<string, string> = {
      Accept: 'application/json',
      ...authHeaders,
    };
    if (bodyJson) {
      hdrs['Content-Type'] = 'application/json';
    }
    const headersLiteral = JSON.stringify(hdrs, null, 2).replace(/\n/g, '\n  ');
    const bodyLine = bodyJson
      ? `,\n  body: JSON.stringify(${bodyJson.replace(/\n/g, '\n  ')})`
      : '';

    return `const res = await fetch('${url}', {\n  method: '${endpoint.method}',\n  headers: ${headersLiteral}${bodyLine}\n});\nconst payload = await res.json();\nif (!payload.success) {\n  throw new Error(payload.error?.message || '请求失败');\n}\nconsole.log(payload.data);`;
  }

  // Python (requests)
  const pyHeaders = JSON.stringify(
    {
      Accept: 'application/json',
      ...authHeaders,
    },
    null,
    2,
  );
  if (bodyJson) {
    return `import requests\n\nresp = requests.request(\n    "${endpoint.method}",\n    "${url}",\n    headers=${pyHeaders},\n    json=${bodyJson
      .replace(/\btrue\b/g, 'True')
      .replace(/\bfalse\b/g, 'False')
      .replace(/\bnull\b/g, 'None')},\n    timeout=15,\n)\npayload = resp.json()\nassert payload["success"], payload.get("error")\nprint(payload["data"])`;
  }

  return `import requests\n\nresp = requests.request(\n    "${endpoint.method}",\n    "${url}",\n    headers=${pyHeaders},\n    timeout=15,\n)\npayload = resp.json()\nassert payload["success"], payload.get("error")\nprint(payload["data"])`;
}
