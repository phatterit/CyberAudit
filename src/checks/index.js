export const CHECKS = [
  // Security
  { id: 'https', category: 'security', weight: 10, severity: 'critical' },
  { id: 'http_redirect', category: 'security', weight: 3, severity: 'medium' },
  { id: 'tls_cert_valid', category: 'security', weight: 10, severity: 'critical' },
  { id: 'tls_cert_expiry', category: 'security', weight: 5, severity: 'high' },
  { id: 'tls_protocol', category: 'security', weight: 4, severity: 'high' },
  { id: 'tls_legacy', category: 'security', weight: 3, severity: 'medium' },
  { id: 'hsts', category: 'security', weight: 6, severity: 'high' },
  { id: 'csp', category: 'security', weight: 6, severity: 'high' },
  { id: 'clickjacking', category: 'security', weight: 4, severity: 'medium' },
  { id: 'x_content_type_options', category: 'security', weight: 3, severity: 'medium' },
  { id: 'referrer_policy', category: 'security', weight: 2, severity: 'low' },
  { id: 'permissions_policy', category: 'security', weight: 1, severity: 'low' },
  { id: 'coop', category: 'security', weight: 1, severity: 'low' },
  { id: 'server_disclosure', category: 'security', weight: 2, severity: 'low' },
  { id: 'cookies', category: 'security', weight: 4, severity: 'medium' },
  { id: 'cors', category: 'security', weight: 3, severity: 'high' },
  { id: 'mixed_content', category: 'security', weight: 4, severity: 'high' },
  { id: 'sri', category: 'security', weight: 2, severity: 'low' },
  { id: 'vulnerable_libs', category: 'security', weight: 3, severity: 'medium' },
  { id: 'sensitive_files', category: 'security', weight: 8, severity: 'critical' },
  { id: 'security_txt', category: 'security', weight: 1, severity: 'low' },

  // DNS & e-mail
  { id: 'dns_spf', category: 'dns', weight: 2, severity: 'medium' },
  { id: 'dns_dmarc', category: 'dns', weight: 2, severity: 'medium' },
  { id: 'dns_caa', category: 'dns', weight: 1, severity: 'low' },
  { id: 'ipv6', category: 'dns', weight: 0, severity: 'info' },

  // Performance
  { id: 'response_time', category: 'performance', weight: 4, severity: 'medium' },
  { id: 'page_size', category: 'performance', weight: 2, severity: 'low' },
  { id: 'compression', category: 'performance', weight: 3, severity: 'medium' },
  { id: 'http2', category: 'performance', weight: 2, severity: 'low' },
  { id: 'caching', category: 'performance', weight: 1, severity: 'low' },
  { id: 'redirects', category: 'performance', weight: 1, severity: 'low' },
  { id: 'render_blocking', category: 'performance', weight: 2, severity: 'low' },

  // SEO, quality & accessibility
  { id: 'page_status', category: 'seo', weight: 3, severity: 'high' },
  { id: 'title', category: 'seo', weight: 3, severity: 'medium' },
  { id: 'meta_description', category: 'seo', weight: 2, severity: 'low' },
  { id: 'viewport', category: 'seo', weight: 3, severity: 'medium' },
  { id: 'html_lang', category: 'seo', weight: 2, severity: 'low' },
  { id: 'h1', category: 'seo', weight: 2, severity: 'low' },
  { id: 'img_alt', category: 'seo', weight: 2, severity: 'low' },
  { id: 'canonical', category: 'seo', weight: 1, severity: 'low' },
  { id: 'robots_txt', category: 'seo', weight: 1, severity: 'low' },
  { id: 'sitemap', category: 'seo', weight: 1, severity: 'low' },
  { id: 'noindex', category: 'seo', weight: 2, severity: 'medium' },
  { id: 'open_graph', category: 'seo', weight: 1, severity: 'low' },
  { id: 'favicon', category: 'seo', weight: 1, severity: 'low' },
  { id: 'charset', category: 'seo', weight: 1, severity: 'low' },
  { id: 'doctype', category: 'seo', weight: 1, severity: 'low' },
  { id: 'structured_data', category: 'seo', weight: 0, severity: 'info' },
];

export const CHECK_MAP = new Map(CHECKS.map((c) => [c.id, c]));
export const CHECK_IDS = CHECKS.map((c) => c.id);

export function finding(id, status, params = {}, evidence = null) {
  const meta = CHECK_MAP.get(id);
  if (!meta) {
    throw new Error(`Unknown check id: ${id}`);
  }
  return {
    id,
    category: meta.category,
    weight: meta.weight,
    severity: meta.severity,
    status,
    params,
    evidence,
  };
}
