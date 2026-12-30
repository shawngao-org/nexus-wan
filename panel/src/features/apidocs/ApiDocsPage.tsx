import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  BookOpen,
  ChevronDown,
  ChevronUp,
  KeyRound,
  Play,
  RotateCcw,
  Search,
  Terminal,
} from 'lucide-react';
import {
  Badge,
  Button,
  Card,
  CopySnippet,
  EmptyState,
  Input,
  Select,
  Tabs,
  cn,
  useToast,
} from '@nexuswan/ui';
import { PageHeader } from '../../components/PageHeader';
import {
  API_CATEGORIES,
  API_ENDPOINTS,
  type ApiAuthMode,
  type ApiCategoryKey,
  type ApiEndpointDoc,
  type ApiFieldDoc,
  type HttpMethod,
} from './apiCatalog';
import { generateCodeSnippet, resolveEndpointUrl, type CodeLang } from './snippetBuilder';

type DetailTab = 'spec' | 'playground';
type PlaygroundAuthChoice = 'session' | 'api_token' | 'device_token' | 'none';

const METHOD_STYLES: Record<HttpMethod, string> = {
  GET: 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 border-emerald-500/25',
  POST: 'bg-indigo-500/12 text-indigo-600 dark:text-indigo-400 border-indigo-500/25',
  PUT: 'bg-amber-500/12 text-amber-600 dark:text-amber-400 border-amber-500/25',
  PATCH: 'bg-sky-500/12 text-sky-600 dark:text-sky-400 border-sky-500/25',
  DELETE: 'bg-rose-500/12 text-rose-600 dark:text-rose-400 border-rose-500/25',
};

const AUTH_LABELS: Record<ApiAuthMode, { label: string; tone: 'accent' | 'warning' | 'neutral' | 'success' }> = {
  user_or_token: { label: 'API 令牌 / 登录会话', tone: 'accent' },
  jwt_only: { label: '仅限登录会话 (JWT)', tone: 'warning' },
  device_token: { label: '设备凭证 (X-Device-Token)', tone: 'neutral' },
  public: { label: '公开接口（免认证）', tone: 'success' },
};

function MethodBadge({ method, compact = false }: { method: HttpMethod; compact?: boolean }) {
  return (
    <span
      className={cn(
        'inline-flex shrink-0 items-center justify-center rounded-md border font-mono font-semibold tracking-tight',
        compact ? 'w-13 py-0.5 text-[10px]' : 'px-2 py-0.5 text-xs',
        METHOD_STYLES[method],
      )}
    >
      {method}
    </span>
  );
}

function FieldTable({ title, fields }: { title: string; fields?: ApiFieldDoc[] }) {
  if (!fields || fields.length === 0) return null;
  return (
    <div className="space-y-2">
      <h4 className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">{title}</h4>

      {/* Mobile stacked field list */}
      <div className="divide-y divide-zinc-200/60 rounded-xl border border-zinc-200/80 bg-zinc-50/50 text-xs sm:hidden dark:divide-zinc-800/70 dark:border-zinc-800 dark:bg-zinc-950/40">
        {fields.map((f) => (
          <div key={f.name} className="space-y-1 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">{f.name}</span>
                <span className="font-mono text-[11px] text-indigo-600 dark:text-indigo-400">{f.type}</span>
              </div>
              {f.required ? (
                <Badge tone="danger">必填</Badge>
              ) : (
                <span className="text-[11px] text-zinc-400">可选</span>
              )}
            </div>
            <p className="text-zinc-600 dark:text-zinc-300">{f.description}</p>
          </div>
        ))}
      </div>

      {/* Desktop field table */}
      <div className="hidden overflow-x-auto rounded-xl border border-zinc-200/80 sm:block dark:border-zinc-800">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-zinc-200/80 bg-zinc-50/80 text-zinc-500 dark:border-zinc-800 dark:bg-zinc-950/60 dark:text-zinc-400">
            <tr>
              <th className="px-3.5 py-2 font-medium whitespace-nowrap">字段名</th>
              <th className="px-3.5 py-2 font-medium whitespace-nowrap">类型</th>
              <th className="px-3.5 py-2 font-medium whitespace-nowrap">必填</th>
              <th className="px-3.5 py-2 font-medium">说明</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/70">
            {fields.map((f) => (
              <tr key={f.name}>
                <td className="px-3.5 py-2.5 font-mono font-medium whitespace-nowrap text-zinc-900 dark:text-zinc-100">
                  {f.name}
                </td>
                <td className="px-3.5 py-2.5 font-mono text-[11px] whitespace-nowrap text-indigo-600 dark:text-indigo-400">
                  {f.type}
                </td>
                <td className="px-3.5 py-2.5 whitespace-nowrap">
                  {f.required ? (
                    <Badge tone="danger">必填</Badge>
                  ) : (
                    <span className="text-zinc-400">可选</span>
                  )}
                </td>
                <td className="px-3.5 py-2.5 text-zinc-600 dark:text-zinc-300">{f.description}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

interface LiveResponseState {
  status: number;
  statusText: string;
  latencyMs: number;
  requestId: string;
  bodyFormatted: string;
}

export function ApiDocsPage() {
  const toast = useToast();
  const detailCardRef = useRef<HTMLDivElement | null>(null);

  const defaultOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8090';
  const [showGuide, setShowGuide] = useState(true);
  const [activeCategory, setActiveCategory] = useState<ApiCategoryKey | 'all'>('all');
  const [keyword, setKeyword] = useState('');
  const [selectedId, setSelectedId] = useState<string>(API_ENDPOINTS[0].id);

  // Code snippet & Playground shared inputs
  const [detailTab, setDetailTab] = useState<DetailTab>('spec');
  const [codeLang, setCodeLang] = useState<CodeLang>('curl');
  const [customApiToken, setCustomApiToken] = useState('');
  const [customDeviceToken, setCustomDeviceToken] = useState('');

  // Per-endpoint interactive inputs
  const [pathValues, setPathValues] = useState<Record<string, string>>({});
  const [queryValues, setQueryValues] = useState<Record<string, string>>({});
  const [bodyText, setBodyText] = useState<string>('');
  const [authChoice, setAuthChoice] = useState<PlaygroundAuthChoice>('session');
  const [sending, setSending] = useState(false);
  const [liveResp, setLiveResp] = useState<LiveResponseState | null>(null);

  const filteredEndpoints = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return API_ENDPOINTS.filter((ep) => {
      if (activeCategory !== 'all' && ep.category !== activeCategory) {
        return false;
      }
      if (!q) return true;
      return (
        ep.title.toLowerCase().includes(q) ||
        ep.path.toLowerCase().includes(q) ||
        ep.method.toLowerCase().includes(q) ||
        ep.summary.toLowerCase().includes(q) ||
        (ep.privilege && ep.privilege.toLowerCase().includes(q))
      );
    });
  }, [activeCategory, keyword]);

  const selectedEndpoint = useMemo<ApiEndpointDoc>(() => {
    return (
      filteredEndpoints.find((e) => e.id === selectedId) ||
      API_ENDPOINTS.find((e) => e.id === selectedId) ||
      filteredEndpoints[0] ||
      API_ENDPOINTS[0]
    );
  }, [filteredEndpoints, selectedId]);

  // Reset interactive form defaults when switching endpoints
  useEffect(() => {
    setPathValues({});
    setQueryValues({});
    setLiveResp(null);
    if (
      selectedEndpoint.method !== 'GET' &&
      selectedEndpoint.method !== 'DELETE' &&
      selectedEndpoint.requestExample !== undefined
    ) {
      setBodyText(JSON.stringify(selectedEndpoint.requestExample, null, 2));
    } else {
      setBodyText('');
    }

    if (selectedEndpoint.isStream && detailTab === 'playground') {
      setDetailTab('spec');
    }

    if (selectedEndpoint.auth === 'public') {
      setAuthChoice('none');
    } else if (selectedEndpoint.auth === 'device_token') {
      setAuthChoice('device_token');
    } else if (selectedEndpoint.auth === 'jwt_only') {
      setAuthChoice('session');
    } else {
      setAuthChoice(customApiToken.trim() ? 'api_token' : 'session');
    }
  }, [selectedEndpoint]); // eslint-disable-line react-hooks/exhaustive-deps

  const categoryCounts = useMemo(() => {
    const counts: Record<string, number> = { all: API_ENDPOINTS.length };
    for (const c of API_CATEGORIES) counts[c.key] = 0;
    for (const ep of API_ENDPOINTS) counts[ep.category] = (counts[ep.category] || 0) + 1;
    return counts;
  }, []);

  const groupedFiltered = useMemo(() => {
    return API_CATEGORIES.map((cat) => ({
      ...cat,
      items: filteredEndpoints.filter((ep) => ep.category === cat.key),
    })).filter((g) => g.items.length > 0);
  }, [filteredEndpoints]);

  const codeSnippet = useMemo(
    () =>
      generateCodeSnippet(
        codeLang,
        selectedEndpoint,
        defaultOrigin,
        pathValues,
        queryValues,
        customApiToken,
        customDeviceToken,
        detailTab === 'playground' ? bodyText : undefined,
      ),
    [
      bodyText,
      codeLang,
      customApiToken,
      customDeviceToken,
      defaultOrigin,
      detailTab,
      pathValues,
      queryValues,
      selectedEndpoint,
    ],
  );

  const envelopeExample = useMemo(() => {
    if (selectedEndpoint.isStream) {
      return JSON.stringify(selectedEndpoint.responseExample, null, 2);
    }
    return JSON.stringify(
      {
        success: true,
        data: selectedEndpoint.responseExample,
        request_id: 'req_4f8a9c12e7b30d56a1c2',
      },
      null,
      2,
    );
  }, [selectedEndpoint]);

  const handleSendPlaygroundRequest = async (e: React.FormEvent) => {
    e.preventDefault();

    for (const param of selectedEndpoint.pathParams || []) {
      if (!(pathValues[param.name] || '').trim()) {
        toast.error(`请填写路径参数 :${param.name}`);
        return;
      }
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
    };

    if (authChoice === 'session') {
      const accessTok = window.localStorage.getItem('nexuswan_access_token');
      if (accessTok) {
        headers['Authorization'] = `Bearer ${accessTok}`;
      }
    } else if (authChoice === 'api_token') {
      const raw = customApiToken.trim();
      if (!raw) {
        toast.error('请填写要用于测试的 API 令牌');
        return;
      }
      headers['Authorization'] = raw.startsWith('NexusWANAPIToken=')
        ? raw
        : `NexusWANAPIToken=${raw}`;
    } else if (authChoice === 'device_token') {
      const raw = customDeviceToken.trim();
      if (!raw) {
        toast.error('请填写 X-Device-Token 设备同步凭证');
        return;
      }
      headers['X-Device-Token'] = raw;
    }

    let requestBody: string | undefined;
    const allowsBody = selectedEndpoint.method !== 'GET' && selectedEndpoint.method !== 'DELETE';
    if (allowsBody && bodyText.trim()) {
      try {
        JSON.parse(bodyText);
      } catch {
        toast.error('请求体不是合法的 JSON 格式，请检查语法');
        return;
      }
      headers['Content-Type'] = 'application/json';
      requestBody = bodyText;
    }

    const targetUrl = resolveEndpointUrl(defaultOrigin, selectedEndpoint, pathValues, queryValues);
    setSending(true);
    const startAt = performance.now();

    try {
      const res = await fetch(targetUrl, {
        method: selectedEndpoint.method,
        headers,
        credentials: authChoice === 'session' ? 'include' : 'omit',
        body: requestBody,
      });
      const elapsed = Math.round(performance.now() - startAt);
      const text = await res.text();
      let formatted = text;
      let reqId = res.headers.get('X-Request-ID') || '';

      try {
        const parsed = JSON.parse(text) as { request_id?: string };
        formatted = JSON.stringify(parsed, null, 2);
        if (!reqId && parsed.request_id) {
          reqId = parsed.request_id;
        }
      } catch {
        // Keep raw response body if non-JSON
      }

      setLiveResp({
        status: res.status,
        statusText: res.statusText || (res.ok ? 'OK' : 'Error'),
        latencyMs: elapsed,
        requestId: reqId,
        bodyFormatted: formatted,
      });
    } catch (err) {
      toast.error('请求发送失败', err instanceof Error ? err.message : '网络连接异常');
    } finally {
      setSending(false);
    }
  };

  const authMeta = AUTH_LABELS[selectedEndpoint.auth];

  return (
    <div className="space-y-5">
      <PageHeader
        title="API 文档"
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={() => setShowGuide((v) => !v)}>
              <BookOpen className="h-3.5 w-3.5" />
              <span>{showGuide ? '收起接入说明' : '展开接入说明'}</span>
              {showGuide ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            </Button>
            <Link to="/account">
              <Button size="sm">
                <KeyRound className="h-3.5 w-3.5" />
                <span>创建 / 管理 API 令牌</span>
              </Button>
            </Link>
          </>
        }
      />

      {/* Quick-Start & Conventions Guide */}
      {showGuide && (
        <div className="grid gap-4 lg:grid-cols-3">
          <Card className="space-y-3 p-4.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">1. 接口基础地址</span>
              <Badge tone="neutral">JSON / UTF-8</Badge>
            </div>
            <CopySnippet code={`${defaultOrigin}/api/v1`} />
            <p className="text-xs leading-relaxed text-zinc-500 dark:text-zinc-400">
              所有请求与响应均使用 <code className="rounded bg-zinc-100 px-1 py-0.5 font-mono dark:bg-zinc-800">application/json</code>，每次调用均返回唯一 <code className="rounded bg-zinc-100 px-1 py-0.5 font-mono dark:bg-zinc-800">request_id</code> 便于日志排查。
            </p>
          </Card>

          <Card className="space-y-3 p-4.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">2. 外部脚本认证（推荐 API 令牌）</span>
              <Badge tone="accent">支持权限隔离</Badge>
            </div>
            <CopySnippet code="Authorization: NexusWANAPIToken=用户名!令牌名=nxwt_密钥" />
            <p className="text-xs leading-relaxed text-zinc-500 dark:text-zinc-400">
              前往「个人设置 → API 令牌」签发。开启「独立权限限制」的令牌还可在「用户与权限 → 资源路径权限」中按单个专网最小化授权。
            </p>
          </Card>

          <Card className="space-y-3 p-4.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">3. 统一响应格式与错误码</span>
              <Badge tone="success">标准信封</Badge>
            </div>
            <CopySnippet
              code={`{\n  "success": true,\n  "data": { ... },\n  "request_id": "req_..."\n}`}
            />
            <div className="flex flex-wrap gap-1">
              <Badge tone="neutral">400 INVALID_ARGUMENT</Badge>
              <Badge tone="neutral">401 AUTH_UNAUTHORIZED</Badge>
              <Badge tone="neutral">403 AUTH_FORBIDDEN</Badge>
              <Badge tone="neutral">429 RATE_LIMITED</Badge>
            </div>
          </Card>
        </div>
      )}

      {/* Search & Category Filter Bar */}
      <Card className="space-y-3.5 p-4">
        <div className="flex flex-col justify-between gap-3 lg:flex-row lg:items-center">
          <div className="relative flex-1 lg:max-w-md">
            <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-zinc-400" />
            <input
              type="search"
              placeholder="搜索接口名称、URL 路径或权限点（如 /peers、redeem、passkey）..."
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              className="h-9 w-full rounded-lg border border-zinc-200 bg-zinc-50 pr-3 pl-9 text-xs text-zinc-900 placeholder:text-zinc-400 focus:border-indigo-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950/70 dark:text-zinc-100"
            />
          </div>

          <div className="flex items-center gap-2">
            <input
              type="password"
              placeholder="可选：填入 API 令牌自动嵌入代码示例与调试..."
              value={customApiToken}
              onChange={(e) => setCustomApiToken(e.target.value)}
              className="h-9 w-full rounded-lg border border-zinc-200 bg-zinc-50 px-3 font-mono text-xs text-zinc-900 placeholder:font-sans placeholder:text-zinc-400 focus:border-indigo-500 focus:outline-none lg:w-72 dark:border-zinc-800 dark:bg-zinc-950/70 dark:text-zinc-100"
            />
          </div>
        </div>

        <div className="flex items-center gap-1.5 overflow-x-auto pb-1 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden sm:flex-wrap sm:overflow-visible sm:pb-0">
          <button
            type="button"
            onClick={() => setActiveCategory('all')}
            className={cn(
              'inline-flex shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1.5 text-xs font-medium transition',
              activeCategory === 'all'
                ? 'bg-indigo-600 text-white shadow-2xs'
                : 'bg-zinc-100 text-zinc-600 hover:bg-zinc-200/70 dark:bg-zinc-800/80 dark:text-zinc-300 dark:hover:bg-zinc-800',
            )}
          >
            <span>全部接口</span>
            <span
              className={cn(
                'rounded-full px-1.5 text-[10px] tabular-nums',
                activeCategory === 'all' ? 'bg-white/20 text-white' : 'bg-zinc-200/90 dark:bg-zinc-700',
              )}
            >
              {categoryCounts.all}
            </span>
          </button>

          {API_CATEGORIES.map((cat) => {
            const active = activeCategory === cat.key;
            return (
              <button
                key={cat.key}
                type="button"
                onClick={() => setActiveCategory(cat.key)}
                className={cn(
                  'inline-flex shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1.5 text-xs font-medium transition',
                  active
                    ? 'bg-indigo-600 text-white shadow-2xs'
                    : 'bg-zinc-100 text-zinc-600 hover:bg-zinc-200/70 dark:bg-zinc-800/80 dark:text-zinc-300 dark:hover:bg-zinc-800',
                )}
              >
                <span>{cat.label}</span>
                <span
                  className={cn(
                    'rounded-full px-1.5 text-[10px] tabular-nums',
                    active ? 'bg-white/20 text-white' : 'bg-zinc-200/90 dark:bg-zinc-700',
                  )}
                >
                  {categoryCounts[cat.key]}
                </span>
              </button>
            );
          })}
        </div>
      </Card>

      {/* Main Master-Detail Workspace */}
      {filteredEndpoints.length === 0 ? (
        <EmptyState title="未找到匹配的 API 接口" description="请尝试更换搜索关键词或切换接口分类。" />
      ) : (
        <div className="grid items-start gap-5 lg:grid-cols-12 lg:gap-6">
          {/* Left Directory List */}
          <Card className="max-h-64 overflow-y-auto p-2.5 lg:sticky lg:top-6 lg:col-span-4 lg:max-h-[74vh]">
            <div className="space-y-4">
              {groupedFiltered.map((group) => (
                <div key={group.key} className="space-y-1">
                  <div className="px-2.5 pt-1 text-[11px] font-semibold tracking-wider text-zinc-400 uppercase">
                    {group.label}
                  </div>
                  {group.items.map((ep) => {
                    const active = ep.id === selectedEndpoint.id;
                    const shortPath = ep.path.replace(/^\/api\/v1/, '');
                    return (
                      <button
                        key={ep.id}
                        type="button"
                        onClick={() => {
                          setSelectedId(ep.id);
                          if (typeof window !== 'undefined' && window.innerWidth < 1024) {
                            window.setTimeout(() => {
                              detailCardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                            }, 50);
                          }
                        }}
                        className={cn(
                          'flex w-full cursor-pointer items-start gap-2.5 rounded-xl px-2.5 py-2 text-left transition',
                          active
                            ? 'bg-indigo-600/10 ring-1 ring-indigo-500/30 dark:bg-indigo-500/15'
                            : 'hover:bg-zinc-100/80 dark:hover:bg-zinc-800/50',
                        )}
                      >
                        <MethodBadge method={ep.method} compact />
                        <div className="min-w-0 flex-1">
                          <div
                            className={cn(
                              'truncate text-xs font-medium',
                              active
                                ? 'text-indigo-700 dark:text-indigo-300'
                                : 'text-zinc-900 dark:text-zinc-100',
                            )}
                          >
                            {ep.title}
                          </div>
                          <div className="mt-0.5 truncate font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                            {shortPath}
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              ))}
            </div>
          </Card>

          {/* Right Endpoint Detail & Live Playground */}
          <Card ref={detailCardRef} className="min-w-0 space-y-5 lg:col-span-8">
            {/* Endpoint Header */}
            <div className="space-y-3 border-b border-zinc-200/80 pb-4 dark:border-zinc-800">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={authMeta.tone}>{authMeta.label}</Badge>
                  {selectedEndpoint.privilege && (
                    <Badge tone="neutral">
                      权限: {selectedEndpoint.privilege}
                      {selectedEndpoint.resourcePathHint ? ` @ ${selectedEndpoint.resourcePathHint}` : ''}
                    </Badge>
                  )}
                  {selectedEndpoint.isStream && <Badge tone="warning">长连接流式接口</Badge>}
                </div>

                {!selectedEndpoint.isStream && (
                  <Tabs<DetailTab>
                    tabs={[
                      { key: 'spec', label: '接口参数与示例' },
                      { key: 'playground', label: '在线调试' },
                    ]}
                    activeKey={detailTab}
                    onChange={setDetailTab}
                  />
                )}
              </div>

              <div>
                <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-50">
                  {selectedEndpoint.title}
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-zinc-600 dark:text-zinc-400">
                  {selectedEndpoint.summary}
                </p>
              </div>

              <div className="flex items-center gap-2.5 rounded-xl border border-zinc-200/80 bg-zinc-50/90 px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950/70">
                <MethodBadge method={selectedEndpoint.method} />
                <code className="min-w-0 flex-1 break-all font-mono text-xs font-medium text-zinc-900 dark:text-zinc-100">
                  {selectedEndpoint.path}
                </code>
              </div>
            </div>

            {detailTab === 'spec' ? (
              <div className="space-y-5">
                <FieldTable title="路径参数 (Path Parameters)" fields={selectedEndpoint.pathParams} />
                <FieldTable title="查询参数 (Query Parameters)" fields={selectedEndpoint.queryParams} />
                <FieldTable title="请求体字段 (JSON Body)" fields={selectedEndpoint.bodyFields} />

                {/* Multi-language Code Example */}
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                      <Terminal className="h-3.5 w-3.5 text-indigo-500" />
                      <span>请求调用示例</span>
                    </div>
                    <Tabs<CodeLang>
                      tabs={[
                        { key: 'curl', label: 'cURL' },
                        { key: 'javascript', label: 'JavaScript' },
                        { key: 'python', label: 'Python' },
                      ]}
                      activeKey={codeLang}
                      onChange={setCodeLang}
                    />
                  </div>
                  <CopySnippet code={codeSnippet} />
                </div>

                {/* Response Example */}
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">响应示例</h4>
                  <CopySnippet code={envelopeExample} className="max-h-80" />
                </div>
              </div>
            ) : (
              <form onSubmit={handleSendPlaygroundRequest} className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <Select
                    label="调试认证方式"
                    value={authChoice}
                    onChange={(e) => setAuthChoice(e.target.value as PlaygroundAuthChoice)}
                    options={[
                      { value: 'session', label: '使用当前面板已登录会话 (Bearer JWT)' },
                      { value: 'api_token', label: '使用自定义 API 令牌 (NexusWANAPIToken)' },
                      { value: 'device_token', label: '使用客户端设备凭证 (X-Device-Token)' },
                      { value: 'none', label: '不携带认证请求头' },
                    ]}
                  />

                  {authChoice === 'api_token' && (
                    <Input
                      label="API 令牌密钥"
                      placeholder="username!token_name=nxwt_..."
                      value={customApiToken}
                      onChange={(e) => setCustomApiToken(e.target.value)}
                      className="font-mono text-xs"
                    />
                  )}

                  {authChoice === 'device_token' && (
                    <Input
                      label="X-Device-Token"
                      placeholder="nxwd_..."
                      value={customDeviceToken}
                      onChange={(e) => setCustomDeviceToken(e.target.value)}
                      className="font-mono text-xs"
                    />
                  )}
                </div>

                {/* Dynamic Path Params */}
                {selectedEndpoint.pathParams && selectedEndpoint.pathParams.length > 0 && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    {selectedEndpoint.pathParams.map((p) => (
                      <Input
                        key={p.name}
                        label={`路径参数 :${p.name}`}
                        placeholder={p.description}
                        value={pathValues[p.name] || ''}
                        onChange={(e) =>
                          setPathValues((prev) => ({ ...prev, [p.name]: e.target.value }))
                        }
                        className="font-mono text-xs"
                        required
                      />
                    ))}
                  </div>
                )}

                {/* Dynamic Query Params */}
                {selectedEndpoint.queryParams && selectedEndpoint.queryParams.length > 0 && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    {selectedEndpoint.queryParams.map((qp) => (
                      <Input
                        key={qp.name}
                        label={`查询参数 ?${qp.name}=`}
                        placeholder={qp.description}
                        value={queryValues[qp.name] || ''}
                        onChange={(e) =>
                          setQueryValues((prev) => ({ ...prev, [qp.name]: e.target.value }))
                        }
                        className="font-mono text-xs"
                      />
                    ))}
                  </div>
                )}

                {/* JSON Body Editor */}
                {selectedEndpoint.method !== 'GET' && selectedEndpoint.method !== 'DELETE' && (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                        请求体 (JSON)
                      </label>
                      {selectedEndpoint.requestExample !== undefined && (
                        <button
                          type="button"
                          onClick={() =>
                            setBodyText(JSON.stringify(selectedEndpoint.requestExample, null, 2))
                          }
                          className="inline-flex items-center gap-1 text-xs text-indigo-600 hover:underline dark:text-indigo-400"
                        >
                          <RotateCcw className="h-3 w-3" />
                          <span>恢复示例</span>
                        </button>
                      )}
                    </div>
                    <textarea
                      rows={7}
                      value={bodyText}
                      onChange={(e) => setBodyText(e.target.value)}
                      spellCheck={false}
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 p-3 font-mono text-xs leading-relaxed text-zinc-900 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-zinc-800 dark:bg-zinc-950/80 dark:text-zinc-100"
                    />
                  </div>
                )}

                <div className="flex flex-col gap-2.5 pt-1 sm:flex-row sm:items-center sm:justify-between">
                  <code className="max-w-full truncate font-mono text-[11px] text-zinc-500">
                    {selectedEndpoint.method}{' '}
                    {resolveEndpointUrl(defaultOrigin, selectedEndpoint, pathValues, queryValues)}
                  </code>
                  <Button type="submit" loading={sending} className="w-full sm:w-auto">
                    <Play className="h-3.5 w-3.5" />
                    <span>发送请求</span>
                  </Button>
                </div>

                {/* Live Response Output */}
                {liveResp && (
                  <div className="space-y-2 border-t border-zinc-200/80 pt-4 dark:border-zinc-800">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-zinc-800 dark:text-zinc-200">真实响应结果</span>
                        <Badge tone={liveResp.status >= 200 && liveResp.status < 300 ? 'success' : 'danger'}>
                          HTTP {liveResp.status}
                        </Badge>
                        <Badge tone="neutral">{liveResp.latencyMs} ms</Badge>
                      </div>
                      {liveResp.requestId && (
                        <span className="font-mono text-[11px] text-zinc-400">
                          {liveResp.requestId}
                        </span>
                      )}
                    </div>
                    <CopySnippet code={liveResp.bodyFormatted} className="max-h-96" />
                  </div>
                )}
              </form>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
