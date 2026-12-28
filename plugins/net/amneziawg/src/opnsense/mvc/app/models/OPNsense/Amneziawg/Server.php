<?php

/*
 * Copyright (C) 2018 Michael Muenz <m.muenz@gmail.com>
 * Copyright (C) 2026 AmneziaWG Contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Amneziawg;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class Server extends BaseModel
{
    /**
     * Validate a 32-byte Base64-encoded WireGuard / AmneziaWG key
     */
    private function isValidKey32(string $val): bool
    {
        $decoded = base64_decode(trim($val), true);
        return $decoded !== false && strlen($decoded) === 32;
    }

    /**
     * Parse "a" or "a-b" range string and validate bounds
     */
    private function parseRange(string $val, int $maxBound, int $minBound = 0): ?array
    {
        $val = trim($val);
        if ($val === '') {
            return null;
        }
        $parts = explode('-', $val);
        if (count($parts) < 1 || count($parts) > 2) {
            return null;
        }
        if (!ctype_digit($parts[0])) {
            return null;
        }
        $lo = (int)$parts[0];
        $hi = $lo;
        if (count($parts) === 2) {
            if (!ctype_digit($parts[1])) {
                return null;
            }
            $hi = (int)$parts[1];
        }
        if ($lo < $minBound || $hi < $lo || $hi > $maxBound) {
            return null;
        }
        return [$lo, $hi];
    }

    /**
     * Validate CPS I1-I5 tag chain syntax (<b 0x...>, <t>, <r N>, <rc N>, <rd N>) and compute total packet size
     */
    private function isValidCpsChain(string $spec, ?int &$totalBytes = null): bool
    {
        $spec = trim($spec);
        $totalBytes = 0;
        if ($spec === '') {
            return true;
        }
        $pos = 0;
        $len = strlen($spec);
        $tagCount = 0;
        while ($pos < $len) {
            $start = strpos($spec, '<', $pos);
            if ($start === false) {
                if (trim(substr($spec, $pos)) !== '') {
                    return false;
                }
                break;
            }
            if (trim(substr($spec, $pos, $start - $pos)) !== '') {
                return false;
            }
            $end = strpos($spec, '>', $start);
            if ($end === false) {
                return false;
            }
            $tagContent = trim(substr($spec, $start + 1, $end - $start - 1));
            if ($tagContent === '') {
                return false;
            }
            $parts = preg_split('/\s+/', $tagContent);
            if (count($parts) > 2) {
                return false;
            }
            $tagName = $parts[0];
            $arg = $parts[1] ?? '';

            switch ($tagName) {
                case 'b':
                    $hex = str_starts_with($arg, '0x') ? substr($arg, 2) : $arg;
                    if ($hex === '' || strlen($hex) % 2 !== 0 || !ctype_xdigit($hex)) {
                        return false;
                    }
                    $totalBytes += intdiv(strlen($hex), 2);
                    break;
                case 't':
                    if ($arg !== '') {
                        return false;
                    }
                    $totalBytes += 4;
                    break;
                case 'r':
                case 'rc':
                case 'rd':
                    if ($arg === '' || !ctype_digit($arg) || (int)$arg <= 0 || (int)$arg > 1000) {
                        return false;
                    }
                    $totalBytes += (int)$arg;
                    break;
                default:
                    return false;
            }
            $tagCount++;
            $pos = $end + 1;
        }
        return $tagCount > 0;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        // Pre-collect listen ports across all enabled instances to catch cross-instance collisions
        $enabledPorts = [];
        foreach ($this->servers->server->iterateItems() as $key => $srv) {
            if ((string)$srv->enabled === '1') {
                $p = trim((string)$srv->port);
                if ($p !== '') {
                    $enabledPorts[$p][] = $key;
                }
            }
        }

        foreach ($this->servers->server->iterateItems() as $key => $server) {
            if (!$validateFullModel && !$server->isFieldChanged()) {
                continue;
            }
            $ref = $server->__reference;
            $effectiveMtu = (string)$server->mtu !== '' ? (int)(string)$server->mtu : 1420;

            // -1. Reject duplicate ListenPort across enabled instances (prevents silent async UDP bind failure)
            $portStr = trim((string)$server->port);
            if ((string)$server->enabled === '1' && $portStr !== '' && isset($enabledPorts[$portStr]) && count($enabledPorts[$portStr]) > 1) {
                $messages->appendMessage(
                    new Message(
                        sprintf(
                            gettext('Listen port %s is already used by another enabled AmneziaWG instance.'),
                            $portStr
                        ),
                        $ref . '.port'
                    )
                );
            }

            // 0. Validate 32-byte Curve25519 keys (prevent broken syncconf on truncated Base64)
            $privkey = trim((string)$server->privkey);
            if ($privkey !== '' && !$this->isValidKey32($privkey)) {
                $messages->appendMessage(
                    new Message(
                        gettext('Private key must be a valid 32-byte Base64-encoded key.'),
                        $ref . '.privkey'
                    )
                );
            }
            $pubkey = trim((string)$server->pubkey);
            if ($pubkey !== '' && !$this->isValidKey32($pubkey)) {
                $messages->appendMessage(
                    new Message(
                        gettext('Public key must be a valid 32-byte Base64-encoded key.'),
                        $ref . '.pubkey'
                    )
                );
            }

            // 1. Validate Jc, Jmin, Jmax consistency (prevent fastrandn(max-min) underflow, 0-byte junk, and MTU fragmentation)
            $jc = (string)$server->jc !== '' ? (int)(string)$server->jc : 0;
            $jmin = (string)$server->jmin !== '' ? (int)(string)$server->jmin : 0;
            $jmax = (string)$server->jmax !== '' ? (int)(string)$server->jmax : 0;
            if ($jc > 0 || $jmin > 0 || $jmax > 0) {
                if ($jc > 0 && $jmin < 1) {
                    $messages->appendMessage(
                        new Message(
                            gettext('Jmin must be at least 1 byte when Junk packets (Jc) are enabled.'),
                            $ref . '.jmin'
                        )
                    );
                }
                if ($jmin >= $jmax) {
                    $messages->appendMessage(
                        new Message(
                            gettext('Jmax must be strictly greater than Jmin when Junk packets are configured.'),
                            $ref . '.jmax'
                        )
                    );
                } elseif ($jmax > $effectiveMtu) {
                    $messages->appendMessage(
                        new Message(
                            sprintf(
                                gettext('Jmax (%d) must not exceed interface MTU (%d) to prevent IP fragmentation.'),
                                $jmax,
                                $effectiveMtu
                            ),
                            $ref . '.jmax'
                        )
                    );
                }
            }

            // 1b. Validate S1-S4 against MTU and handshake packet length collisions when RandomTrailers is off
            $s1Val = (string)$server->s1 !== '' ? (int)(string)$server->s1 : 0;
            $s2Val = (string)$server->s2 !== '' ? (int)(string)$server->s2 : 0;
            $s3Val = (string)$server->s3 !== '' ? (int)(string)$server->s3 : 0;
            $s4Val = (string)$server->s4 !== '' ? (int)(string)$server->s4 : 0;
            if ($s1Val + 148 > $effectiveMtu) {
                $messages->appendMessage(
                    new Message(
                        gettext('S1 + 148 exceeds interface MTU.'),
                        $ref . '.s1'
                    )
                );
            }
            if ($s2Val + 92 > $effectiveMtu) {
                $messages->appendMessage(
                    new Message(
                        gettext('S2 + 92 exceeds interface MTU.'),
                        $ref . '.s2'
                    )
                );
            }
            if ($s3Val + 64 > $effectiveMtu) {
                $messages->appendMessage(
                    new Message(
                        gettext('S3 + 64 exceeds interface MTU.'),
                        $ref . '.s3'
                    )
                );
            }
            if ($s4Val + 32 > $effectiveMtu) {
                $messages->appendMessage(
                    new Message(
                        gettext('S4 + 32 exceeds interface MTU.'),
                        $ref . '.s4'
                    )
                );
            }
            if ((string)$server->random_trailers !== '1') {
                if (($s1Val + 148) === ($s2Val + 92)) {
                    $messages->appendMessage(
                        new Message(
                            gettext('S2 must not equal S1 + 56 when Random Trailers is disabled (causes Init/Response packet size collision).'),
                            $ref . '.s2'
                        )
                    );
                }
                if (($s1Val + 148) === ($s3Val + 64)) {
                    $messages->appendMessage(
                        new Message(
                            gettext('S3 must not equal S1 + 84 when Random Trailers is disabled (causes Init/Cookie packet size collision).'),
                            $ref . '.s3'
                        )
                    );
                }
                if (($s2Val + 92) === ($s3Val + 64)) {
                    $messages->appendMessage(
                        new Message(
                            gettext('S3 must not equal S2 + 28 when Random Trailers is disabled (causes Response/Cookie packet size collision).'),
                            $ref . '.s3'
                        )
                    );
                }
            }

            // 2. Validate H1-H4 uint32 ranges (>= 1 to avoid IsZero and uint32 wraparound) and non-overlapping constraint
            $headerDefaults = ['h1' => [1, 1], 'h2' => [2, 2], 'h3' => [3, 3], 'h4' => [4, 4]];
            $parsedHeaders = [];
            foreach ($headerDefaults as $hField => $defaultRange) {
                $rawVal = (string)$server->$hField;
                if ($rawVal === '') {
                    $parsedHeaders[$hField] = $defaultRange;
                } else {
                    $range = $this->parseRange($rawVal, 4294967295, 1);
                    if ($range === null) {
                        $messages->appendMessage(
                            new Message(
                                gettext('Invalid header range: specify a value or range (lo-hi) between 1 and 4294967295 where lo <= hi.'),
                                $ref . '.' . $hField
                            )
                        );
                    } else {
                        $parsedHeaders[$hField] = $range;
                    }
                }
            }
            $hKeys = array_keys($parsedHeaders);
            $hCount = count($hKeys);
            for ($i = 0; $i < $hCount; $i++) {
                for ($j = $i + 1; $j < $hCount; $j++) {
                    $left = $parsedHeaders[$hKeys[$i]];
                    $right = $parsedHeaders[$hKeys[$j]];
                    if ($left[0] <= $right[1] && $right[0] <= $left[1]) {
                        $messages->appendMessage(
                            new Message(
                                sprintf(
                                    gettext('Header range %s overlaps with %s. H1-H4 ranges must not overlap.'),
                                    strtoupper($hKeys[$j]),
                                    strtoupper($hKeys[$i])
                                ),
                                $ref . '.' . $hKeys[$j]
                            )
                        );
                    }
                }
            }

            // 2b. When RandomTrailers is enabled with ranged H1-H3 headers, unequal S1-S4 causes
            // DeterminePacketTypeAndPadding() to misclassify encrypted transport packets as handshakes
            if ((string)$server->random_trailers === '1') {
                $hasRangedHandshakeHeader = false;
                foreach (['h1', 'h2', 'h3'] as $hh) {
                    if (isset($parsedHeaders[$hh]) && $parsedHeaders[$hh][1] > $parsedHeaders[$hh][0]) {
                        $hasRangedHandshakeHeader = true;
                        break;
                    }
                }
                $sMismatch = ($s1Val !== $s2Val) || ($s2Val !== $s3Val) || ($s3Val !== $s4Val);
                if ($sMismatch && $hasRangedHandshakeHeader) {
                    $messages->appendMessage(
                        new Message(
                            gettext('S1, S2, S3, and S4 must be identical when Random Trailers is enabled with ranged H1-H3 headers to prevent random transport packet misidentification and drops.'),
                            $ref . '.s4'
                        )
                    );
                }
            }

            // 3. Validate AmneziaWG 3.1 HeaderProtectionKey & S1-S4 >= 12 requirement
            $hpk = trim((string)$server->header_protection_key);
            if ($hpk !== '') {
                if (!$this->isValidKey32($hpk)) {
                    $messages->appendMessage(
                        new Message(
                            gettext('Header Protection Key must be a valid 32-byte Base64-encoded key.'),
                            $ref . '.header_protection_key'
                        )
                    );
                }
                foreach (['s1', 's2', 's3', 's4'] as $sField) {
                    $sVal = (string)$server->$sField !== '' ? (int)(string)$server->$sField : 0;
                    if ($sVal < 12) {
                        $messages->appendMessage(
                            new Message(
                                sprintf(
                                    gettext('%s must be at least 12 bytes when Header Protection Key is enabled.'),
                                    strtoupper($sField)
                                ),
                                $ref . '.' . $sField
                            )
                        );
                    }
                }
            }

            // 4. Validate uint16 range fields (ContentPaddingAddition allows 0; Timings require >= 1 when set)
            $uint16RangeFields = [
                'content_padding_addition' => 0,
                'rekey_after_time' => 1,
                'rekey_timeout' => 1,
                'reject_after_time' => 1,
                'keepalive_timeout' => 1,
                'max_handshake_attempts' => 1,
            ];
            $parsedTimings = [];
            foreach ($uint16RangeFields as $rField => $minVal) {
                $rawVal = (string)$server->$rField;
                if ($rawVal !== '') {
                    $range = $this->parseRange($rawVal, 65535, $minVal);
                    if ($range === null) {
                        $messages->appendMessage(
                            new Message(
                                sprintf(
                                    gettext('Specify a valid value or range (lo-hi) between %d and 65535 where lo <= hi.'),
                                    $minVal
                                ),
                                $ref . '.' . $rField
                            )
                        );
                    } else {
                        $parsedTimings[$rField] = $range;
                    }
                }
            }

            // Check RejectAfterTime > KeepaliveTimeout + RekeyTimeout and > RekeyAfterTime + KeepaliveTimeout + RekeyTimeout
            $rekeyHi = $parsedTimings['rekey_after_time'][1] ?? 120;
            $rejectLo = $parsedTimings['reject_after_time'][0] ?? 180;
            $keepaliveLo = $parsedTimings['keepalive_timeout'][0] ?? 10;
            $rekeyTimeoutLo = $parsedTimings['rekey_timeout'][0] ?? 5;
            if (
                isset($parsedTimings['rekey_after_time']) ||
                isset($parsedTimings['reject_after_time']) ||
                isset($parsedTimings['keepalive_timeout']) ||
                isset($parsedTimings['rekey_timeout'])
            ) {
                $targetField = isset($parsedTimings['reject_after_time'])
                    ? 'reject_after_time'
                    : (isset($parsedTimings['rekey_after_time'])
                        ? 'rekey_after_time'
                        : (isset($parsedTimings['keepalive_timeout']) ? 'keepalive_timeout' : 'rekey_timeout'));
                if ($rejectLo <= ($keepaliveLo + $rekeyTimeoutLo)) {
                    $messages->appendMessage(
                        new Message(
                            gettext('RejectAfterTime must be greater than KeepaliveTimeout + RekeyTimeout.'),
                            $ref . '.' . $targetField
                        )
                    );
                } elseif ($rejectLo <= ($rekeyHi + $keepaliveLo + $rekeyTimeoutLo)) {
                    $messages->appendMessage(
                        new Message(
                            gettext('RejectAfterTime lower bound must exceed RekeyAfterTime upper bound + KeepaliveTimeout + RekeyTimeout so sessions rekey before expiring.'),
                            $ref . '.' . $targetField
                        )
                    );
                }
            }

            // 5. Validate CPS signature packets I1-I5 (pure read-only validation, no model mutation)
            foreach (['i1', 'i2', 'i3', 'i4', 'i5'] as $iField) {
                $rawSpec = (string)$server->$iField;
                if ($rawSpec !== '') {
                    $cpsBytes = 0;
                    if (str_contains($rawSpec, '&lt;') || str_contains($rawSpec, '&gt;')) {
                        $messages->appendMessage(
                            new Message(
                                sprintf(
                                    gettext('CPS packet %s contains HTML-encoded brackets (&lt;/&gt;). Use raw angle brackets: <b 0x...>, <t>, <r N>, <rc N>, <rd N>.'),
                                    strtoupper($iField)
                                ),
                                $ref . '.' . $iField
                            )
                        );
                    } elseif (str_contains($rawSpec, '<c>') || str_contains($rawSpec, '<c ')) {
                        $messages->appendMessage(
                            new Message(
                                sprintf(
                                    gettext('Tag <c> is not supported by standard AmneziaWG clients and causes IPC error -22. Please remove <c> from %s. Supported tags: <b 0x...>, <t>, <r N>, <rc N>, <rd N>.'),
                                    strtoupper($iField)
                                ),
                                $ref . '.' . $iField
                            )
                        );
                    } elseif (!$this->isValidCpsChain($rawSpec, $cpsBytes)) {
                        $messages->appendMessage(
                            new Message(
                                sprintf(
                                    gettext('Invalid CPS signature syntax in %s. Expected official tags: <b 0x...>, <t>, <r N>, <rc N>, <rd N>.'),
                                    strtoupper($iField)
                                ),
                                $ref . '.' . $iField
                            )
                        );
                    } elseif ($cpsBytes > $effectiveMtu) {
                        $messages->appendMessage(
                            new Message(
                                sprintf(
                                    gettext('CPS packet %s size (%d bytes) exceeds interface MTU (%d bytes) and will cause fragmentation.'),
                                    strtoupper($iField),
                                    $cpsBytes,
                                    $effectiveMtu
                                ),
                                $ref . '.' . $iField
                            )
                        );
                    }
                }
            }
        }

        return $messages;
    }
}
