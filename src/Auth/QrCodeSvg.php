<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Pure-PHP ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC Level L, Versions 1–10).
 * Generates TOTP QR codes completely locally without sending secrets to any third-party service.
 */
final class QrCodeSvg
{
    /**
     * Version => [ecCodewordsPerBlock, g1Blocks, g1DataCodewords, g2Blocks, g2DataCodewords].
     *
     * @var array<int, array{0: int, 1: int, 2: int, 3: int, 4: int}>
     */
    private const VERSION_SPEC = [
        1 => [7, 1, 19, 0, 0],
        2 => [10, 1, 34, 0, 0],
        3 => [15, 1, 55, 0, 0],
        4 => [20, 1, 80, 0, 0],
        5 => [26, 1, 108, 0, 0],
        6 => [18, 2, 68, 0, 0],
        7 => [20, 2, 78, 0, 0],
        8 => [24, 2, 97, 0, 0],
        9 => [30, 2, 116, 0, 0],
        10 => [18, 2, 68, 2, 69],
    ];

    /**
     * @var array<int, list<int>>
     */
    private const ALIGNMENT = [
        1 => [],
        2 => [6, 18],
        3 => [6, 22],
        4 => [6, 26],
        5 => [6, 30],
        6 => [6, 34],
        7 => [6, 22, 38],
        8 => [6, 24, 42],
        9 => [6, 26, 46],
        10 => [6, 28, 50],
    ];

    /**
     * @return list<list<int>>|null
     */
    public static function encodeMatrix(string $text): ?array
    {
        $len = strlen($text);
        if ($len === 0) {
            return null;
        }
        $version = self::chooseVersion($len);
        if ($version === null) {
            return null;
        }

        $spec = self::VERSION_SPEC[$version];
        $totalDataBytes = $spec[1] * $spec[2] + $spec[3] * $spec[4];

        // Build bit stream: Mode 0100 (Byte), char count (8 bits for v1-9, 16 bits for v10), bytes, terminator, padding.
        $bits = '0100';
        $countBits = $version <= 9 ? 8 : 16;
        $bits .= str_pad(decbin($len), $countBits, '0', STR_PAD_LEFT);
        for ($i = 0; $i < $len; $i++) {
            $bits .= str_pad(decbin(ord($text[$i])), 8, '0', STR_PAD_LEFT);
        }
        $maxBits = $totalDataBytes * 8;
        $bits .= str_repeat('0', min(4, $maxBits - strlen($bits)));
        if (strlen($bits) % 8 !== 0) {
            $bits .= str_repeat('0', 8 - (strlen($bits) % 8));
        }

        $dataBytes = [];
        $bitLen = strlen($bits);
        for ($i = 0; $i < $bitLen; $i += 8) {
            $dataBytes[] = (int) bindec(substr($bits, $i, 8));
        }
        $padBytes = [0xEC, 0x11];
        $padIdx = 0;
        while (count($dataBytes) < $totalDataBytes) {
            $dataBytes[] = $padBytes[$padIdx % 2];
            $padIdx++;
        }

        // Split into RS blocks and interleave data + error correction codewords.
        $ecLen = $spec[0];
        $blocksData = [];
        $blocksEc = [];
        $offset = 0;
        for ($b = 0; $b < $spec[1]; $b++) {
            $chunk = array_slice($dataBytes, $offset, $spec[2]);
            $offset += $spec[2];
            $blocksData[] = $chunk;
            $blocksEc[] = self::rsEncode($chunk, $ecLen);
        }
        for ($b = 0; $b < $spec[3]; $b++) {
            $chunk = array_slice($dataBytes, $offset, $spec[4]);
            $offset += $spec[4];
            $blocksData[] = $chunk;
            $blocksEc[] = self::rsEncode($chunk, $ecLen);
        }

        $finalBytes = [];
        $maxBlockData = max($spec[2], $spec[4]);
        for ($i = 0; $i < $maxBlockData; $i++) {
            foreach ($blocksData as $block) {
                if (isset($block[$i])) {
                    $finalBytes[] = $block[$i];
                }
            }
        }
        for ($i = 0; $i < $ecLen; $i++) {
            foreach ($blocksEc as $ec) {
                $finalBytes[] = $ec[$i];
            }
        }

        $size = 17 + 4 * $version;
        $matrix = array_fill(0, $size, array_fill(0, $size, 0));
        $reserved = array_fill(0, $size, array_fill(0, $size, false));

        self::placeFunctionPatterns($matrix, $reserved, $version, $size);
        self::placeDataBits($matrix, $reserved, $size, $finalBytes);

        // Evaluate all 8 masks and choose the lowest penalty score.
        $bestMask = 0;
        $bestScore = PHP_INT_MAX;
        $bestMatrix = $matrix;
        for ($mask = 0; $mask < 8; $mask++) {
            $candidate = self::applyMask($matrix, $reserved, $size, $mask);
            self::placeFormatInfo($candidate, $size, $mask);
            if ($version >= 7) {
                self::placeVersionInfo($candidate, $size, $version);
            }
            $score = self::penaltyScore($candidate, $size);
            if ($score < $bestScore) {
                $bestScore = $score;
                $bestMask = $mask;
                $bestMatrix = $candidate;
            }
        }
        unset($bestMask);

        return $bestMatrix;
    }

    public static function render(string $text, int $pixelSize = 200): string
    {
        $matrix = self::encodeMatrix($text);
        if ($matrix === null) {
            return '';
        }
        $size = count($matrix);
        $quiet = 4;
        $total = $size + $quiet * 2;
        $path = '';
        for ($y = 0; $y < $size; $y++) {
            for ($x = 0; $x < $size; $x++) {
                if ($matrix[$y][$x] === 1) {
                    $px = $x + $quiet;
                    $py = $y + $quiet;
                    $path .= "M{$px},{$py}h1v1h-1z";
                }
            }
        }
        $dim = max(120, min(400, $pixelSize));

        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $total . ' ' . $total
            . '" width="' . $dim . '" height="' . $dim
            . '" role="img" aria-label="' . esc_attr__('Authenticator QR Code', 'aria-security-suite')
            . '" shape-rendering="crispEdges" style="background:#fff;border:1px solid #dcdcde;border-radius:6px">'
            . '<rect width="100%" height="100%" fill="#ffffff"/>'
            . '<path fill="#1d2327" d="' . $path . '"/></svg>';
    }

    private static function chooseVersion(int $byteLen): ?int
    {
        foreach (self::VERSION_SPEC as $v => $spec) {
            $totalBytes = $spec[1] * $spec[2] + $spec[3] * $spec[4];
            $overheadBits = 4 + ($v <= 9 ? 8 : 16);
            $capacity = (int) floor(($totalBytes * 8 - $overheadBits) / 8);
            if ($byteLen <= $capacity) {
                return $v;
            }
        }

        return null;
    }

    /**
     * @param list<int> $data
     * @return list<int>
     */
    private static function rsEncode(array $data, int $ecLen): array
    {
        $gen = [1];
        for ($i = 0; $i < $ecLen; $i++) {
            $gen = self::polyMul($gen, [1, self::gfPow(2, $i)]);
        }
        $msg = array_merge($data, array_fill(0, $ecLen, 0));
        $dataLen = count($data);
        for ($i = 0; $i < $dataLen; $i++) {
            $coef = $msg[$i];
            if ($coef !== 0) {
                for ($j = 0; $j <= $ecLen; $j++) {
                    $msg[$i + $j] ^= self::gfMul($gen[$j], $coef);
                }
            }
        }

        return array_slice($msg, $dataLen);
    }

    /**
     * @param list<int> $p
     * @param list<int> $q
     * @return list<int>
     */
    private static function polyMul(array $p, array $q): array
    {
        $out = array_fill(0, count($p) + count($q) - 1, 0);
        foreach ($p as $i => $a) {
            foreach ($q as $j => $b) {
                $out[$i + $j] ^= self::gfMul($a, $b);
            }
        }

        return $out;
    }

    private static function gfMul(int $a, int $b): int
    {
        $r = 0;
        while ($b > 0) {
            if (($b & 1) !== 0) {
                $r ^= $a;
            }
            $a <<= 1;
            if (($a & 0x100) !== 0) {
                $a ^= 0x11D;
            }
            $b >>= 1;
        }

        return $r;
    }

    private static function gfPow(int $base, int $exp): int
    {
        $r = 1;
        for ($i = 0; $i < $exp; $i++) {
            $r = self::gfMul($r, $base);
        }

        return $r;
    }

    /**
     * @param list<list<int>>  $matrix
     * @param list<list<bool>> $reserved
     */
    private static function placeFunctionPatterns(array &$matrix, array &$reserved, int $version, int $size): void
    {
        // Finder patterns + separators (top-left, top-right, bottom-left).
        $finders = [[0, 0], [$size - 7, 0], [0, $size - 7]];
        foreach ($finders as [$fx, $fy]) {
            for ($dy = -1; $dy <= 7; $dy++) {
                for ($dx = -1; $dx <= 7; $dx++) {
                    $x = $fx + $dx;
                    $y = $fy + $dy;
                    if ($x < 0 || $x >= $size || $y < 0 || $y >= $size) {
                        continue;
                    }
                    $on = ($dx >= 0 && $dx <= 6 && $dy >= 0 && $dy <= 6) && (
                        $dx === 0 || $dx === 6 || $dy === 0 || $dy === 6
                        || ($dx >= 2 && $dx <= 4 && $dy >= 2 && $dy <= 4)
                    );
                    $matrix[$y][$x] = $on ? 1 : 0;
                    $reserved[$y][$x] = true;
                }
            }
        }

        // Alignment patterns.
        $centers = self::ALIGNMENT[$version];
        foreach ($centers as $cy) {
            foreach ($centers as $cx) {
                if ($reserved[$cy][$cx]) {
                    continue;
                }
                for ($dy = -2; $dy <= 2; $dy++) {
                    for ($dx = -2; $dx <= 2; $dx++) {
                        $on = max(abs($dx), abs($dy)) !== 1;
                        $matrix[$cy + $dy][$cx + $dx] = $on ? 1 : 0;
                        $reserved[$cy + $dy][$cx + $dx] = true;
                    }
                }
            }
        }

        // Timing patterns.
        for ($i = 8; $i < $size - 8; $i++) {
            $val = ($i % 2 === 0) ? 1 : 0;
            if (! $reserved[6][$i]) {
                $matrix[6][$i] = $val;
                $reserved[6][$i] = true;
            }
            if (! $reserved[$i][6]) {
                $matrix[$i][6] = $val;
                $reserved[$i][6] = true;
            }
        }

        // Dark module & reserve format info areas.
        $matrix[4 * $version + 9][8] = 1;
        $reserved[4 * $version + 9][8] = true;

        for ($i = 0; $i < 9; $i++) {
            if ($i !== 6) {
                $reserved[8][$i] = true;
                $reserved[$i][8] = true;
            }
        }
        for ($i = $size - 8; $i < $size; $i++) {
            $reserved[8][$i] = true;
            $reserved[$i][8] = true;
        }

        // Reserve version info areas (v >= 7).
        if ($version >= 7) {
            for ($i = 0; $i < 6; $i++) {
                for ($j = 0; $j < 3; $j++) {
                    $reserved[$i][$size - 11 + $j] = true;
                    $reserved[$size - 11 + $j][$i] = true;
                }
            }
        }
    }

    /**
     * @param list<list<int>>  $matrix
     * @param list<list<bool>> $reserved
     * @param list<int>        $bytes
     */
    private static function placeDataBits(array &$matrix, array $reserved, int $size, array $bytes): void
    {
        $bits = [];
        foreach ($bytes as $b) {
            for ($i = 7; $i >= 0; $i--) {
                $bits[] = ($b >> $i) & 1;
            }
        }
        $bitIdx = 0;
        $totalBits = count($bits);
        $up = true;
        for ($col = $size - 1; $col > 0; $col -= 2) {
            if ($col === 6) {
                $col--;
            }
            for ($rowStep = 0; $rowStep < $size; $rowStep++) {
                $y = $up ? ($size - 1 - $rowStep) : $rowStep;
                for ($c = 0; $c < 2; $c++) {
                    $x = $col - $c;
                    if (! $reserved[$y][$x]) {
                        $matrix[$y][$x] = $bitIdx < $totalBits ? $bits[$bitIdx++] : 0;
                    }
                }
            }
            $up = ! $up;
        }
    }

    /**
     * @param list<list<int>>  $matrix
     * @param list<list<bool>> $reserved
     * @return list<list<int>>
     */
    private static function applyMask(array $matrix, array $reserved, int $size, int $mask): array
    {
        for ($y = 0; $y < $size; $y++) {
            for ($x = 0; $x < $size; $x++) {
                if ($reserved[$y][$x]) {
                    continue;
                }
                $invert = match ($mask) {
                    0 => ($y + $x) % 2 === 0,
                    1 => $y % 2 === 0,
                    2 => $x % 3 === 0,
                    3 => ($y + $x) % 3 === 0,
                    4 => ((int) floor($y / 2) + (int) floor($x / 3)) % 2 === 0,
                    5 => (($y * $x) % 2) + (($y * $x) % 3) === 0,
                    6 => ((($y * $x) % 2) + (($y * $x) % 3)) % 2 === 0,
                    7 => ((($y + $x) % 2) + (($y * $x) % 3)) % 2 === 0,
                    default => false,
                };
                if ($invert) {
                    $matrix[$y][$x] ^= 1;
                }
            }
        }

        return $matrix;
    }

    /**
     * @param list<list<int>> $matrix
     */
    private static function placeFormatInfo(array &$matrix, int $size, int $mask): void
    {
        // EC Level L = 01
        $data = (0b01 << 3) | $mask;
        $rem = $data << 10;
        for ($i = 14; $i >= 10; $i--) {
            if (($rem & (1 << $i)) !== 0) {
                $rem ^= (0x537 << ($i - 10));
            }
        }
        $bits = (($data << 10) | $rem) ^ 0x5412;

        // Top-left around finder (LSB = bit 0 at (8,0)... wait: standard order bit 14 at (8,0) to bit 0 at (0,8))
        $coords1 = [
            [0, 8], [1, 8], [2, 8], [3, 8], [4, 8], [5, 8], [7, 8], [8, 8],
            [8, 7], [8, 5], [8, 4], [8, 3], [8, 2], [8, 1], [8, 0],
        ];
        $coords2 = [
            [8, $size - 1], [8, $size - 2], [8, $size - 3], [8, $size - 4],
            [8, $size - 5], [8, $size - 6], [8, $size - 7],
            [$size - 8, 8], [$size - 7, 8], [$size - 6, 8], [$size - 5, 8],
            [$size - 4, 8], [$size - 3, 8], [$size - 2, 8], [$size - 1, 8],
        ];

        for ($i = 0; $i < 15; $i++) {
            $bit = ($bits >> (14 - $i)) & 1;
            [$x1, $y1] = $coords1[$i];
            [$x2, $y2] = $coords2[$i];
            $matrix[$y1][$x1] = $bit;
            $matrix[$y2][$x2] = $bit;
        }
    }

    /**
     * @param list<list<int>> $matrix
     */
    private static function placeVersionInfo(array &$matrix, int $size, int $version): void
    {
        $rem = $version << 12;
        for ($i = 17; $i >= 12; $i--) {
            if (($rem & (1 << $i)) !== 0) {
                $rem ^= (0x1F25 << ($i - 12));
            }
        }
        $bits = ($version << 12) | $rem;
        for ($i = 0; $i < 18; $i++) {
            $bit = ($bits >> $i) & 1;
            $a = (int) floor($i / 3);
            $b = $size - 11 + ($i % 3);
            $matrix[$a][$b] = $bit;
            $matrix[$b][$a] = $bit;
        }
    }

    /**
     * @param list<list<int>> $matrix
     */
    private static function penaltyScore(array $matrix, int $size): int
    {
        $score = 0;
        // Rule 1: adjacent modules in row/col.
        for ($y = 0; $y < $size; $y++) {
            $run = 1;
            for ($x = 1; $x < $size; $x++) {
                if ($matrix[$y][$x] === $matrix[$y][$x - 1]) {
                    $run++;
                } else {
                    if ($run >= 5) {
                        $score += 3 + ($run - 5);
                    }
                    $run = 1;
                }
            }
            if ($run >= 5) {
                $score += 3 + ($run - 5);
            }
        }
        for ($x = 0; $x < $size; $x++) {
            $run = 1;
            for ($y = 1; $y < $size; $y++) {
                if ($matrix[$y][$x] === $matrix[$y - 1][$x]) {
                    $run++;
                } else {
                    if ($run >= 5) {
                        $score += 3 + ($run - 5);
                    }
                    $run = 1;
                }
            }
            if ($run >= 5) {
                $score += 3 + ($run - 5);
            }
        }
        // Rule 2: 2x2 blocks.
        for ($y = 0; $y < $size - 1; $y++) {
            for ($x = 0; $x < $size - 1; $x++) {
                $c = $matrix[$y][$x];
                if ($c === $matrix[$y][$x + 1] && $c === $matrix[$y + 1][$x] && $c === $matrix[$y + 1][$x + 1]) {
                    $score += 3;
                }
            }
        }

        return $score;
    }
}
