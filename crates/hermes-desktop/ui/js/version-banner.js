                            // WP-9.1: Dynamische Build-Info (Version + Git-SHA aus dem Gateway);
                            // statischer Text bleibt Fallback, falls der Endpunkt nicht erreichbar ist.
                            document.addEventListener('DOMContentLoaded', () => {
                              if (typeof API_BASE === 'undefined') return; // Fallback-Text bleibt sichtbar
                              fetch(`${API_BASE}/api/version`)
                                .then(r => (r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status))))
                                .then(v => {
                                  window.__hermesVersionInfo = v;
                                  const e = document.getElementById('version-info');
                                  if (e && v.version) e.textContent = `v${v.version} \u00b7 build ${v.git_sha || '?'}`;
                                  const sb = document.getElementById('sb-version');
                                  if (sb && v.version) sb.textContent = `v${v.version}`;
                                  const sr = document.getElementById('settings-release-build');
                                  if (sr && v.version) sr.textContent = `v${v.version} \u00b7 build ${v.git_sha || '?'} • Native Rust Workspace • 0 Electron / Python / Node`;
                                })
                                .catch(() => {});
                            });
