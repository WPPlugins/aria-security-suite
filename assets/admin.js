(function ($) {
  'use strict';
  var escapeHtml = function (value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  };
  var isSafeHttpUrl = function (url) {
    try {
      var parsed = new URL(String(url), window.location.origin);
      return parsed.protocol === 'https:' || parsed.protocol === 'http:';
    } catch (e) {
      return false;
    }
  };
  $(function () {
    if (typeof ariasesuRest === 'undefined') {
      return;
    }
    var $box = $('#aria-security-suite-threat-map, #shieldguard-security-threat-map');
    if ($box.length) {
      $.ajax({
        url: ariasesuRest.root + 'threat-map',
        method: 'GET',
        beforeSend: function (xhr) {
          xhr.setRequestHeader('X-WP-Nonce', ariasesuRest.nonce);
        }
      })
        .done(function (data) {
          var pts = data && data.points ? data.points : [];
          if (!pts.length) {
            $box.html('<p>No recent threat events.</p>');
            return;
          }
          var html =
            '<table class="widefat striped"><thead><tr><th>IP</th><th>Type</th><th>Weight</th></tr></thead><tbody>';
          pts.slice(0, 50).forEach(function (p) {
            html +=
              '<tr><td>' +
              escapeHtml(p.ip || p.lat || '') +
              '</td><td>' +
              escapeHtml(p.type || p.lng || '') +
              '</td><td>' +
              escapeHtml(p.weight != null ? p.weight : '') +
              '</td></tr>';
          });
          html += '</tbody></table>';
          $box.html(html);
        })
        .fail(function () {
          $box.html('<p>Failed to load threat map.</p>');
        });
    }

    $('#aria-security-suite-connection-test, #shieldguard-security-connection-test').on('click', function () {
      var $out = $('#aria-security-suite-connection-test-result, #shieldguard-security-connection-test-result');
      $out.text('…');
      $.ajax({
        url: ariasesuRest.root + 'connection-test',
        method: 'GET',
        beforeSend: function (xhr) {
          xhr.setRequestHeader('X-WP-Nonce', ariasesuRest.nonce);
        }
      })
        .done(function (data) {
          $out.text(data && data.ok ? 'OK' : JSON.stringify(data));
        })
        .fail(function (xhr) {
          $out.text('Failed: ' + (xhr.responseText || xhr.statusText));
        });
    });

    $('#aria-security-suite-quota-refresh, #shieldguard-security-quota-refresh').on('click', function () {
      var $btn = $(this);
      $btn.prop('disabled', true);
      $.ajax({
        url: ariasesuRest.root + 'quota/refresh',
        method: 'POST',
        beforeSend: function (xhr) {
          xhr.setRequestHeader('X-WP-Nonce', ariasesuRest.nonce);
        }
      })
        .always(function () {
          $btn.prop('disabled', false);
        })
        .done(function () {
          window.location.reload();
        });
    });

    $('#aria-security-suite-audit-pdf, #shieldguard-security-audit-pdf').on('click', function () {
      var $out = $('#aria-security-suite-audit-result, #shieldguard-security-audit-result');
      $out.text('Requesting…');
      $.ajax({
        url: ariasesuRest.root + 'audit-pdf',
        method: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({ period: '30d' }),
        beforeSend: function (xhr) {
          xhr.setRequestHeader('X-WP-Nonce', ariasesuRest.nonce);
        }
      })
        .done(function (data) {
          if (data && data.download_url && isSafeHttpUrl(data.download_url)) {
            $out.empty().append(
              $('<p>').append(
                $('<a>', {
                  href: data.download_url,
                  target: '_blank',
                  rel: 'noopener noreferrer',
                  text: 'Download PDF'
                })
              )
            );
          } else if (data && data.html) {
            var w = window.open('', '_blank');
            if (w) {
              w.document.write(data.html);
              w.document.close();
            }
            $out.text('Opened local report.');
          } else {
            $out.text(JSON.stringify(data));
          }
        })
        .fail(function (xhr) {
          $out.text('Failed: ' + (xhr.responseText || xhr.statusText));
        });
    });

    $('#aria-security-suite-push-sync, #shieldguard-security-push-sync').on('click', function () {
      var $out = $('#aria-security-suite-push-sync-result, #shieldguard-security-push-sync-result');
      $out.text('…');
      $.ajax({
        url: ariasesuRest.root + 'settings/push-sync',
        method: 'POST',
        beforeSend: function (xhr) {
          xhr.setRequestHeader('X-WP-Nonce', ariasesuRest.nonce);
        }
      })
        .done(function (data) {
          $out.text(data && data.ok ? 'OK' : JSON.stringify(data));
        })
        .fail(function (xhr) {
          $out.text('Failed: ' + (xhr.responseText || xhr.statusText));
        });
    });

    $('#aria-security-suite-backup-request, #shieldguard-security-backup-request').on('click', function () {
      var $out = $('#aria-security-suite-backup-result, #shieldguard-security-backup-result');
      if (!window.confirm('Request encrypted backup to the API?')) {
        return;
      }
      $out.text('…');
      $.ajax({
        url: ariasesuRest.root + 'backups/request',
        method: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({ scope: 'full' }),
        beforeSend: function (xhr) {
          xhr.setRequestHeader('X-WP-Nonce', ariasesuRest.nonce);
        }
      })
        .done(function (data) {
          $out.text(JSON.stringify(data));
        })
        .fail(function (xhr) {
          $out.text('Failed: ' + (xhr.responseText || xhr.statusText));
        });
    });

    $('#aria-security-suite-backup-restore, #shieldguard-security-backup-restore').on('click', function () {
      var id = window.prompt('Backup ID', '');
      if (!id) {
        return;
      }
      var $out = $('#aria-security-suite-backup-result, #shieldguard-security-backup-result');
      if (!window.confirm('Send restore request to the API for this backup ID?')) {
        return;
      }
      $out.text('…');
      $.ajax({
        url: ariasesuRest.root + 'backups/restore',
        method: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({ backup_id: id }),
        beforeSend: function (xhr) {
          xhr.setRequestHeader('X-WP-Nonce', ariasesuRest.nonce);
        }
      })
        .done(function (data) {
          $out.text(JSON.stringify(data));
        })
        .fail(function (xhr) {
          $out.text('Failed: ' + (xhr.responseText || xhr.statusText));
        });
    });

    // Wizard Logic
    $('.ariasesu-wizard-next').on('click', function(e) {
      e.preventDefault();
      var nextStep = $(this).data('next');
      
      if (nextStep === 2) {
        var level = $('input[name="ariasesu_level"]:checked').val();
        $('#ariasesu-step-1').removeClass('is-active');
        $('#ariasesu-step-2').addClass('is-active');

        $.ajax({
          url: ajaxurl,
          method: 'POST',
          data: {
            action: 'ariasesu_wizard_save',
            nonce: ariasesuRest.nonce,
            level: level
          }
        }).done(function(res) {
          if (res && res.success && res.data && res.data.redirect) {
            window.location.href = res.data.redirect;
          } else {
            alert((res && res.data && res.data.message) || 'Error saving settings');
            $('#ariasesu-step-2').removeClass('is-active');
            $('#ariasesu-step-1').addClass('is-active');
          }
        }).fail(function() {
          alert('Error saving settings');
          $('#ariasesu-step-2').removeClass('is-active');
          $('#ariasesu-step-1').addClass('is-active');
        });
      }
    });

    // Live Traffic
    var $trafficDash = $('.ariasesu-traffic-dashboard');
    if ($trafficDash.length) {
      var trafficTimer;
      var trafficInFlight = false;
      var fetchTraffic = function() {
        if (trafficInFlight) {
          return;
        }
        trafficInFlight = true;
        $.ajax({
          url: ariasesuRest.root + 'live-traffic',
          method: 'GET',
          beforeSend: function(xhr) {
            xhr.setRequestHeader('X-WP-Nonce', ariasesuRest.nonce);
          }
        }).done(function(data) {
          if (data && data.events) {
            // Update table
            var tbody = '';
            data.events.forEach(function(ev) {
              var statusClass = 'ariasesu-traffic-status--ok';
              if (ev.status >= 300) statusClass = 'ariasesu-traffic-status--warn';
              if (ev.status >= 400) statusClass = 'ariasesu-traffic-status--danger';
              tbody += '<tr>';
              tbody += '<td>' + escapeHtml(ev.time) + '</td>';
              tbody += '<td><code>' + escapeHtml(ev.ip) + '</code></td>';
              tbody += '<td><strong>' + escapeHtml(ev.method) + '</strong> ' + escapeHtml(ev.uri) + '<br><small class="ariasesu-traffic-ua">' + escapeHtml(ev.user_agent) + '</small></td>';
              tbody += '<td><span class="ariasesu-traffic-status ' + statusClass + '">' + escapeHtml(ev.status) + '</span></td>';
              tbody += '</tr>';
            });
            if (tbody === '') {
              tbody = '<tr><td colspan="4">No recent traffic found.</td></tr>';
            }
            $('#ariasesu-traffic-table tbody').html(tbody);

            // Update stats
            if (data.chart) {
              $('#ts-2xx').text(data.chart['2xx']);
              $('#ts-3xx').text(data.chart['3xx']);
              $('#ts-4xx').text(data.chart['4xx']);
              $('#ts-5xx').text(data.chart['5xx']);
            }
          }
        }).always(function() {
          trafficInFlight = false;
        });
      };

      $('#ariasesu-traffic-refresh').on('click', fetchTraffic);

      var startAutoRefresh = function() {
        trafficTimer = setInterval(function() {
          if ($('#ariasesu-traffic-auto').is(':checked') && !document.hidden) {
            fetchTraffic();
          }
        }, 5000);
      };

      $('#ariasesu-traffic-auto').on('change', function() {
        if (this.checked) {
          fetchTraffic();
        }
      });

      fetchTraffic();
      startAutoRefresh();
    }

    var buildRestUrl = function (path) {
      var root = ariasesuRest.root;
      if (root.indexOf('?') !== -1 && path.indexOf('?') !== -1) {
        return root + path.replace('?', '&');
      }
      return root + path;
    };

    var rest = function (path, method, data) {
      return $.ajax({
        url: buildRestUrl(path),
        method: method,
        contentType: data ? 'application/json' : undefined,
        data: data ? JSON.stringify(data) : undefined,
        beforeSend: function (xhr) {
          xhr.setRequestHeader('X-WP-Nonce', ariasesuRest.nonce);
        }
      });
    };

    $('#ariasesu-sessions-refresh').on('click', function () {
      rest('sessions?all=1', 'GET').done(function (data) {
        var rows = '';
        (data.sessions || []).forEach(function (s) {
          rows +=
            '<tr><td>' +
            escapeHtml(s.user_login || s.user_id) +
            (s.is_current ? ' *' : '') +
            '</td><td><code>' +
            escapeHtml(s.ip || '') +
            '</code></td><td><small>' +
            escapeHtml(s.ua || '') +
            '</small></td><td>' +
            escapeHtml(s.login ? new Date(s.login * 1000).toISOString() : '') +
            '</td><td><button type="button" class="button-link ariasesu-kill-session" data-hash="' +
            escapeHtml(s.token_hash || '') +
            '" data-user="' +
            escapeHtml(s.user_id || '') +
            '">End</button></td></tr>';
        });
        if (!rows) {
          rows = '<tr><td colspan="5">No sessions.</td></tr>';
        }
        $('#ariasesu-sessions-table tbody').html(rows);
      });
    });

    $(document).on('click', '.ariasesu-kill-session', function () {
      var hash = $(this).data('hash');
      var user = $(this).data('user');
      rest('sessions/destroy', 'POST', { token_hash: hash, user_id: user }).done(function () {
        $('#ariasesu-sessions-refresh').trigger('click');
      });
    });

    $('#ariasesu-scan-now').on('click', function () {
      var $out = $('#ariasesu-scan-result');
      $out.text('Scanning…');
      rest('scan/now', 'POST').done(function (data) {
        $out.text('Done. Suspicious files: ' + ((data.files && data.files.length) || 0));
      }).fail(function () {
        $out.text('Scan failed.');
      });
    });

    $('#ariasesu-checksum-now').on('click', function () {
      var $out = $('#ariasesu-scan-result');
      $out.text('Verifying…');
      rest('checksums/now', 'POST').done(function (data) {
        $out.text('Checked ' + (data.checked || 0) + ', mismatches ' + ((data.mismatches && data.mismatches.length) || 0));
      }).fail(function () {
        $out.text('Checksum request failed.');
      });
    });

    $(document).on('click', '.ariasesu-restore-q', function () {
      var id = $(this).data('id');
      rest('quarantine/restore', 'POST', { id: id }).done(function () {
        window.location.reload();
      });
    });

    $('#ariasesu-export-csv').on('click', function () {
      rest('export/events', 'GET').done(function (data) {
        var blob = new Blob([data.csv || ''], { type: 'text/csv;charset=utf-8' });
        var a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'aria-events.csv';
        a.click();
      });
    });

    $('#ariasesu-export-html').on('click', function () {
      rest('export/report', 'GET').done(function (data) {
        var w = window.open('', '_blank');
        if (w && data.html) {
          w.document.write(data.html);
          w.document.close();
        }
      });
    });

    $('#ariasesu-local-backup').on('click', function () {
      var $out = $('#ariasesu-tools-result');
      $out.text('Creating…');
      rest('backups/local', 'POST').done(function (data) {
        $out.text(data.ok ? 'Saved: ' + (data.path || 'ok') : 'Failed: ' + (data.error || ''));
        if (data.ok) {
          window.location.reload();
        }
      });
    });

    $(document).on('click', '.ariasesu-delete-backup', function () {
      var name = $(this).data('name');
      if (!name || !window.confirm('Delete backup ' + name + '?')) {
        return;
      }
      rest('backups/local/delete', 'POST', { name: name }).done(function () {
        window.location.reload();
      });
    });

    $('#ariasesu-settings-export').on('click', function () {
      rest('settings/export', 'GET').done(function (data) {
        var json = (data && data.json) || '{}';
        var blob = new Blob([json], { type: 'application/json;charset=utf-8' });
        var a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'aria-security-settings.json';
        a.click();
      });
    });

    $('#ariasesu-settings-import').on('click', function () {
      var raw = $('#ariasesu-settings-import-json').val();
      var $res = $('#ariasesu-settings-import-result');
      if (!raw) {
        $res.text('Paste JSON first.');
        return;
      }
      $res.text('Importing…');
      rest('settings/import', 'POST', { json: raw }).done(function (data) {
        $res.text(data && data.ok ? 'Imported ' + (data.imported || 0) + ' settings.' : 'Error: ' + ((data && data.error) || 'invalid'));
      }).fail(function () {
        $res.text('Import failed.');
      });
    });

    $('#ariasesu-sync-cf-ips').on('click', function () {
      var $out = $('#ariasesu-sync-cf-result');
      $out.text('Syncing…');
      rest('proxies/sync-cf', 'POST').done(function (data) {
        $out.text(data && data.ok ? 'Synced ' + (data.count || 0) + ' ranges.' : 'Sync failed.');
      }).fail(function () {
        $out.text('Sync failed.');
      });
    });

    var loadLockouts = function () {
      rest('lockouts', 'GET').done(function (data) {
        var rows = '';
        (data.temp_bans || []).forEach(function (b) {
          rows +=
            '<tr><td><code>' + escapeHtml(b.ip) + '</code></td><td>' + escapeHtml(b.reason) + '</td><td>' +
            escapeHtml(b.expires_at ? new Date(b.expires_at * 1000).toISOString() : '') +
            '</td><td><button type="button" class="button-link ariasesu-unblock-ip" data-ip="' + escapeHtml(b.ip) + '">Unblock</button> | ' +
            '<button type="button" class="button-link ariasesu-permban-ip" data-ip="' + escapeHtml(b.ip) + '">Ban Permanently</button></td></tr>';
        });
        (data.rate_buckets || []).forEach(function (r) {
          rows +=
            '<tr><td><code>' + escapeHtml(r.bucket) + '</code></td><td>' + escapeHtml(String(r.hits) + ' hits (risk ' + r.risk_score + ')') + '</td><td>' +
            escapeHtml(r.window_start ? new Date((Number(r.window_start) + 300) * 1000).toISOString() : '') +
            '</td><td><button type="button" class="button-link ariasesu-unblock-bucket" data-bucket="' + escapeHtml(r.bucket) + '">Clear</button></td></tr>';
        });
        if (!rows) {
          rows = '<tr><td colspan="4">No active lockouts or temporary bans.</td></tr>';
        }
        $('#ariasesu-lockouts-table tbody').html(rows);
      });
    };

    $('#ariasesu-lockouts-refresh').on('click', loadLockouts);
    $(document).on('click', '.ariasesu-unblock-ip', function () {
      rest('lockouts/unblock', 'POST', { ip: $(this).data('ip') }).done(loadLockouts);
    });
    $(document).on('click', '.ariasesu-unblock-bucket', function () {
      rest('lockouts/unblock', 'POST', { bucket: $(this).data('bucket') }).done(loadLockouts);
    });
    $(document).on('click', '.ariasesu-permban-ip', function () {
      rest('lockouts/ban', 'POST', { ip: $(this).data('ip') }).done(loadLockouts);
    });

    var loadTempAccess = function () {
      rest('temp-access', 'GET').done(function (data) {
        var rows = '';
        (data.items || []).forEach(function (item) {
          rows +=
            '<tr><td><code>' + escapeHtml(item.user_login) + '</code></td><td>' + escapeHtml(item.role) + '</td><td>' +
            escapeHtml(item.note) + '</td><td>' +
            escapeHtml(item.expires_at ? new Date(item.expires_at * 1000).toISOString() : '') + '</td><td>' +
            escapeHtml(item.uses) + '</td><td><button type="button" class="button-link ariasesu-temp-revoke" data-id="' +
            escapeHtml(item.id) + '">Revoke</button></td></tr>';
        });
        if (!rows) {
          rows = '<tr><td colspan="6">No active temporary accounts.</td></tr>';
        }
        $('#ariasesu-temp-table tbody').html(rows);
      });
    };

    $('#ariasesu-temp-refresh').on('click', loadTempAccess);
    $('#ariasesu-temp-create').on('click', function () {
      var $out = $('#ariasesu-temp-created');
      $out.text('Creating…');
      rest('temp-access/create', 'POST', {
        role: $('#ariasesu-temp-role').val(),
        hours: parseInt($('#ariasesu-temp-hours').val(), 10) || 24,
        note: $('#ariasesu-temp-note').val() || ''
      }).done(function (data) {
        if (data && data.ok && data.url) {
          $out.html(
            '<div class="notice notice-success inline"><p><strong>Login URL (copy now):</strong> <code>' +
            escapeHtml(data.url) + '</code></p></div>'
          );
          loadTempAccess();
        } else {
          $out.text('Error: ' + ((data && data.error) || 'failed'));
        }
      });
    });
    $(document).on('click', '.ariasesu-temp-revoke', function () {
      rest('temp-access/revoke', 'POST', { id: $(this).data('id') }).done(loadTempAccess);
    });

    $(document).on('click', '.ariasesu-core-diff', function () {
      var path = $(this).data('path');
      var $pre = $('#ariasesu-diff-viewer');
      $pre.show().text('Loading official diff for ' + path + '…');
      rest('core/diff', 'POST', { path: path }).done(function (data) {
        $pre.text(data && data.ok ? (data.diff || '') : 'Diff error: ' + ((data && data.error) || 'failed'));
      }).fail(function () {
        $pre.text('Failed to fetch diff.');
      });
    });

    $(document).on('click', '.ariasesu-core-repair', function () {
      var path = $(this).data('path');
      if (!window.confirm('Restore ' + path + ' from official checksum-verified WordPress.org source?')) {
        return;
      }
      rest('core/repair', 'POST', { path: path }).done(function (data) {
        if (data && data.ok) {
          window.location.reload();
        } else {
          window.alert('Repair failed: ' + ((data && data.error) || 'unknown'));
        }
      });
    });

    var renderPersistence = function (data) {
      var html = '<ul class="ariasesu-score-recs">';
      html += '<li><strong>Administrators:</strong> ' + escapeHtml(Object.values(data.admins || {}).join(', ')) + '</li>';
      html += '<li><strong>Rogue admins detected:</strong> ' + escapeHtml((data.rogue_admins || []).length) + '</li>';
      html += '<li><strong>Changed MU-plugins:</strong> ' + escapeHtml((data.changed_mu_plugins || []).join(', ') || 'None') + '</li>';
      html += '<li><strong>Changed Drop-ins:</strong> ' + escapeHtml((data.changed_dropins || []).join(', ') || 'None') + '</li>';
      html += '<li><strong>New WP-Cron hooks:</strong> ' + escapeHtml((data.new_cron_hooks || []).join(', ') || 'None') + '</li>';
      html += '</ul>';
      $('#ariasesu-persistence-result').html(html);
    };

    $('#ariasesu-persistence-run').on('click', function () {
      $('#ariasesu-persistence-result').text('Auditing…');
      rest('audit/persistence', 'GET').done(renderPersistence);
    });
    $('#ariasesu-persistence-accept').on('click', function () {
      $('#ariasesu-persistence-result').text('Updating baseline…');
      rest('audit/persistence/accept', 'POST').done(renderPersistence);
    });

    $('#ariasesu-csp-refresh').on('click', function () {
      rest('csp/violations', 'GET').done(function (data) {
        var rows = '';
        (data.violations || []).slice(-25).reverse().forEach(function (v) {
          rows += '<tr><td>' + escapeHtml(v.ts ? new Date(v.ts * 1000).toISOString() : '') + '</td><td><code>' +
            escapeHtml(v.directive) + '</code></td><td><code>' + escapeHtml(v.blocked_uri) + '</code></td><td>' +
            escapeHtml(v.document_uri) + '</td></tr>';
        });
        if (!rows) {
          rows = '<tr><td colspan="4">No CSP violations recorded.</td></tr>';
        }
        $('#ariasesu-csp-table tbody').html(rows);
      });
    });
    $('#ariasesu-csp-clear').on('click', function () {
      rest('csp/clear', 'POST').done(function () {
        $('#ariasesu-csp-table tbody').html('<tr><td colspan="4">No CSP violations recorded.</td></tr>');
      });
    });

    // Emergency Lockdown Mode panic button
    $('#ariasesu-lockdown-toggle').on('click', function () {
      var active = String($(this).data('active')) === '1';
      var msg = active
        ? 'Disable Emergency Lockdown Mode and restore normal visitor access?'
        : 'Activate Emergency Lockdown Mode? This immediately logs out all other users, blocks XML-RPC & anonymous REST, and forces Proof-of-Work challenges for all non-admin visitors.';
      if (!window.confirm(msg)) {
        return;
      }
      rest('lockdown/toggle', 'POST', { enable: !active }).done(function () {
        window.location.reload();
      });
    });

    // Quick Allowlist button (Threat Trends & Event Explorer)
    $(document).on('click', '.ariasesu-allow-ip', function () {
      var ip = $(this).data('ip');
      if (!ip) return;
      rest('lockouts/allow', 'POST', { ip: ip }).done(function (data) {
        if (data && data.ok) {
          window.alert('Added ' + ip + ' to IP allowlist.');
        }
      });
    });

    // Standalone Plugin Health Scanner (WPVulnerability + Abandoned/Closed)
    $('#ariasesu-plugin-health-now').on('click', function () {
      var $out = $('#ariasesu-plugin-health-result');
      $out.text('Scanning plugins against WPVulnerability & WordPress.org…');
      rest('scan/plugin-health', 'POST').done(function (data) {
        var html = '<ul class="ariasesu-score-recs">';
        html += '<li><strong>Checked plugins:</strong> ' + escapeHtml(data.total_plugins || 0) + '</li>';
        html += '<li><strong>Vulnerable:</strong> ' + escapeHtml((data.vulnerable || []).length) + '</li>';
        (data.vulnerable || []).forEach(function (v) {
          html += '<li><code>' + escapeHtml(v.slug) + ' ' + escapeHtml(v.version) + '</code> — ' + escapeHtml(v.title) + (v.cve ? ' (' + escapeHtml(v.cve) + ')' : '') + '</li>';
        });
        html += '<li><strong>Closed on WP.org:</strong> ' + escapeHtml((data.closed || []).length) + '</li>';
        (data.closed || []).forEach(function (c) {
          html += '<li><code>' + escapeHtml(c.slug) + '</code> — ' + escapeHtml(c.reason) + '</li>';
        });
        html += '<li><strong>Abandoned (&gt;2 years):</strong> ' + escapeHtml((data.abandoned || []).length) + '</li>';
        (data.abandoned || []).forEach(function (a) {
          html += '<li><code>' + escapeHtml(a.slug) + '</code> (last updated ' + escapeHtml(a.last_updated) + ')</li>';
        });
        html += '</ul>';
        $out.html(html);
      }).fail(function () {
        $out.text('Plugin health scan failed.');
      });
    });

    // Security Events & Audit Log Explorer
    if ($('#ariasesu-events-table').length) {
      var evPage = 1;
      var typesLoaded = false;
      var loadEvents = function (page) {
        evPage = page || 1;
        var qs = $.param({
          type: $('#ariasesu-ev-type').val() || '',
          level: $('#ariasesu-ev-level').val() || '',
          ip: $('#ariasesu-ev-ip').val() || '',
          q: $('#ariasesu-ev-q').val() || '',
          page: evPage,
          per_page: 25
        });
        rest('events/search?' + qs, 'GET').done(function (data) {
          if (!typesLoaded && Array.isArray(data.types)) {
            typesLoaded = true;
            var $sel = $('#ariasesu-ev-type');
            data.types.forEach(function (t) {
              $sel.append($('<option>', { value: t, text: t }));
            });
          }
          var rows = '';
          (data.rows || []).forEach(function (r) {
            var ipCell = r.ip ? '<code>' + escapeHtml(r.ip) + '</code>' : '—';
            var actions = r.ip
              ? '<button type="button" class="button-link ariasesu-permban-ip" data-ip="' + escapeHtml(r.ip) + '">Ban</button> | ' +
                '<button type="button" class="button-link ariasesu-allow-ip" data-ip="' + escapeHtml(r.ip) + '">Allow</button>'
              : '';
            rows +=
              '<tr><td>' + escapeHtml(r.created_at) + '</td><td><code>' + escapeHtml(r.event_type) +
              '</code></td><td>' + escapeHtml(r.level) + '</td><td>' + ipCell + '</td><td>' +
              escapeHtml(r.message || '') + (r.context ? '<br><small><code>' + escapeHtml(String(r.context).slice(0, 180)) + '</code></small>' : '') +
              '</td><td>' + actions + '</td></tr>';
          });
          if (!rows) {
            rows = '<tr><td colspan="6">No matching events found.</td></tr>';
          }
          $('#ariasesu-events-table tbody').html(rows);
          $('#ariasesu-ev-pager').text('Page ' + (data.page || 1) + ' / ' + (data.pages || 1) + ' (' + (data.total || 0) + ' total)');
          $('#ariasesu-ev-prev').prop('disabled', (data.page || 1) <= 1);
          $('#ariasesu-ev-next').prop('disabled', (data.page || 1) >= (data.pages || 1));
        });
      };

      $('#ariasesu-ev-search').on('click', function () { loadEvents(1); });
      $('#ariasesu-ev-prev').on('click', function () { if (evPage > 1) loadEvents(evPage - 1); });
      $('#ariasesu-ev-next').on('click', function () { loadEvents(evPage + 1); });
      loadEvents(1);
    }

  });
})(jQuery);
