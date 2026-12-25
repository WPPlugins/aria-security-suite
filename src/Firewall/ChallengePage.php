<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

/**
 * Browser Proof-of-Work (SHA-256) challenge page before a hard block.
 * Stops automated bots without CAPTCHAs or third-party services.
 */
final class ChallengePage
{
    private const COOKIE = 'ariasesu_ch';

    public static function hasPassed(): bool
    {
        $got = isset($_COOKIE[self::COOKIE]) ? sanitize_text_field((string) wp_unslash($_COOKIE[self::COOKIE])) : '';
        if ($got === '' || strpos($got, '.') === false) {
            return false;
        }
        [$challenge, $nonce] = explode('.', $got, 2);
        if (! preg_match('/^[a-f0-9]{32}$/', $challenge) || ! preg_match('/^[0-9]{1,12}$/', $nonce)) {
            return false;
        }

        return self::verifyProof($challenge, $nonce, Options::getPowDifficulty());
    }

    public static function verifyProof(string $challenge, string $nonce, int $difficulty): bool
    {
        $valid = hash_equals(self::expectedChallenge(0), $challenge)
            || hash_equals(self::expectedChallenge(-1), $challenge);
        if (! $valid) {
            return false;
        }
        $difficulty = max(2, min(5, $difficulty));
        $digest = hash('sha256', $challenge . ':' . $nonce);

        return strncmp($digest, str_repeat('0', $difficulty), $difficulty) === 0;
    }

    public static function renderAndExit(): void
    {
        $challenge = self::expectedChallenge();
        $difficulty = Options::getPowDifficulty();
        $name = self::COOKIE;
        $secureFlag = is_ssl() ? '; Secure' : '';

        status_header(429);
        nocache_headers();
        header('Content-Type: text/html; charset=utf-8');
        $title = esc_html__('Security check', 'aria-security-suite');
        $msg = esc_html__('Verifying your browser, please wait a moment…', 'aria-security-suite');
        echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">';
        echo '<title>' . $title . '</title>';
        echo '<style>body{font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#f6f7f7;color:#1d2327}.box{background:#fff;padding:2rem 2.5rem;border-radius:10px;border:1px solid #dcdcde;text-align:center;max-width:420px;box-shadow:0 2px 8px rgba(0,0,0,.06)}.spin{width:32px;height:32px;border:3px solid #dcdcde;border-top-color:#2271b1;border-radius:50%;animation:s 1s linear infinite;margin:0 auto 1rem}@keyframes s{to{transform:rotate(360deg)}}</style>';
        echo '</head><body><div class="box"><div class="spin"></div><p id="status">' . $msg . '</p>';
        echo '<noscript><p>' . esc_html__('JavaScript is required to continue.', 'aria-security-suite') . '</p></noscript></div>';
        echo '<script>(async function(){';
        echo 'var ch=' . wp_json_encode($challenge) . ';';
        echo 'var diff=' . (int) $difficulty . ';';
        echo 'var prefix="0".repeat(diff);';
        echo 'var cookieName=' . wp_json_encode($name) . ';';
        echo 'var suffix=' . wp_json_encode('; Path=/; SameSite=Lax; Max-Age=3600' . $secureFlag) . ';';
        // Compact pure-JS SHA-256 fallback for non-HTTPS environments without crypto.subtle.
        echo 'function sha256Fallback(s){function r(n,x){return(x>>>n)|(x<<(32-n))}var m=Math.pow(2,32),i,j,res="",w=[],l=s.length*8,h=[],k=[],pc=0,comp={};for(var c=2;pc<64;c++){if(!comp[c]){for(i=0;i<313;i+=c)comp[i]=c;h[pc]=(Math.pow(c,.5)*m)|0;k[pc++]=(Math.pow(c,1/3)*m)|0}}s+="\x80";while(s.length%64-56)s+="\x00";for(i=0;i<s.length;i++){j=s.charCodeAt(i);w[i>>2]|=j<<((3-i)%4*8)}w[w.length]=(l/m)|0;w[w.length]=l;for(j=0;j<w.length;){var W=w.slice(j,j+=16),oh=h.slice(0);for(i=0;i<64;i++){var w15=W[i-15],w2=W[i-2],a=h[0],e=h[4],t1=h[7]+(r(6,e)^r(11,e)^r(25,e))+((e&h[5])^((~e)&h[6]))+k[i]+(W[i]=i<16?W[i]:(W[i-16]+(r(7,w15)^r(18,w15)^(w15>>>3))+W[i-7]+(r(17,w2)^r(19,w2)^(w2>>>10)))|0),t2=(r(2,a)^r(13,a)^r(22,a))+((a&h[1])^(a&h[2])^(h[1]&h[2]));h=[(t1+t2)|0].concat(h);h[4]=(h[4]+t1)|0}for(i=0;i<8;i++)h[i]=(h[i]+oh[i])|0}for(i=0;i<8;i++){for(j=3;j+1;j--){var b=(h[i]>>(j*8))&255;res+=(b<16?"0":"")+b.toString(16)}}return res}';
        echo 'async function sha256Hex(str){if(window.crypto&&crypto.subtle&&window.TextEncoder){var buf=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(str));var a=Array.from(new Uint8Array(buf));return a.map(function(b){return b.toString(16).padStart(2,"0")}).join("")}return sha256Fallback(str)}';
        echo 'var maxIter=Math.min(8000000,Math.pow(16,diff)*8);var n=0;while(n<maxIter){var h=await sha256Hex(ch+":"+n);if(h.indexOf(prefix)===0){document.cookie=cookieName+"="+ch+"."+n+suffix;window.location.reload();return}n++;if((n&255)===0){await new Promise(function(r){setTimeout(r,0)})}}';
        echo 'var st=document.getElementById("status");if(st){st.textContent="Verification timed out. Please reload the page."}';
        echo '})();</script></body></html>';
        exit;
    }

    public static function expectedChallenge(int $hourOffset = 0): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $server = $_SERVER;
        $ua = RequestSanitizer::userAgent($server);
        $bucket = gmdate('Y-m-d-H', time() + ($hourOffset * HOUR_IN_SECONDS));
        $raw = ClientIp::get() . '|' . substr($ua, 0, 80) . '|' . $bucket;

        return substr(hash_hmac('sha256', $raw, Options::getLoginSecret()), 0, 32);
    }
}
