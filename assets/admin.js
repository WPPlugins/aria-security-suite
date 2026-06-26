(function ($) {
  'use strict';
  $(function () {
    if (typeof ariasesuRest === 'undefined') {
      return;
    }
    var $box = $('#shieldguard-security-threat-map');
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
            $box.html('<p>No data (API may be offline or empty).</p>');
            return;
          }
          var html =
            '<table class="widefat striped"><thead><tr><th>Lat</th><th>Lng</th><th>Weight</th></tr></thead><tbody>';
          pts.slice(0, 50).forEach(function (p) {
            html +=
              '<tr><td>' +
              (p.lat != null ? p.lat : '') +
              '</td><td>' +
              (p.lng != null ? p.lng : '') +
              '</td><td>' +
              (p.weight != null ? p.weight : '') +
              '</td></tr>';
          });
          html += '</tbody></table>';
          $box.html(html);
        })
        .fail(function () {
          $box.html('<p>Failed to load threat map.</p>');
        });
    }

    $('#shieldguard-security-connection-test').on('click', function () {
      var $out = $('#shieldguard-security-connection-test-result');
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

    $('#shieldguard-security-quota-refresh').on('click', function () {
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

    $('#shieldguard-security-audit-pdf').on('click', function () {
      var $out = $('#shieldguard-security-audit-result');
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
          if (data && data.download_url) {
            $out.html(
              '<p><a href="' +
                data.download_url +
                '" target="_blank" rel="noopener noreferrer">Download PDF</a></p>'
            );
          } else {
            $out.text(JSON.stringify(data));
          }
        })
        .fail(function (xhr) {
          $out.text('Failed: ' + (xhr.responseText || xhr.statusText));
        });
    });

    $('#shieldguard-security-push-sync').on('click', function () {
      var $out = $('#shieldguard-security-push-sync-result');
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

    $('#shieldguard-security-backup-request').on('click', function () {
      var $out = $('#shieldguard-security-backup-result');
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

    $('#shieldguard-security-backup-restore').on('click', function () {
      var id = window.prompt('Backup ID', '');
      if (!id) {
        return;
      }
      var $out = $('#shieldguard-security-backup-result');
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
          if (res.success && res.data.redirect) {
            window.location.href = res.data.redirect;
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
      var fetchTraffic = function() {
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
              tbody += '<td>' + ev.time + '</td>';
              tbody += '<td><code>' + ev.ip + '</code></td>';
              tbody += '<td><strong>' + ev.method + '</strong> ' + ev.uri + '<br><small class="ariasesu-traffic-ua">' + ev.user_agent + '</small></td>';
              tbody += '<td><span class="ariasesu-traffic-status ' + statusClass + '">' + ev.status + '</span></td>';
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
        });
      };

      $('#ariasesu-traffic-refresh').on('click', fetchTraffic);

      var startAutoRefresh = function() {
        trafficTimer = setInterval(function() {
          if ($('#ariasesu-traffic-auto').is(':checked')) {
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

  });
})(jQuery);
