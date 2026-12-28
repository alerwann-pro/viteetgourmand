<?php

namespace App\Services;

class JwtService
{
    private string $secretKey;
    private int $ttl;

    public function __construct(?string $secretKey = null, int $ttl = 3600)
    {
        $key = $secretKey ?? (getenv('JWT_KEY') ?: '');
        if (strlen($key) < 32) {
            throw new \RuntimeException('JWT_KEY manquante ou trop courte.');
        }

        $this->secretKey = $key;
        $this->ttl = $ttl;
    }

    public function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public function generateToken(int $userId): string
    {
        $now = time();
        $header = json_encode(['alg' => 'HS256', 'typ' => 'JWT']);
        $payload = json_encode([
            'sub' => $userId,
            'iat' => $now,
            'exp' => $now + $this->ttl,
        ]);

        $b64Header = $this->base64UrlEncode($header);
        $b64Payload = $this->base64UrlEncode($payload);
        $sig = hash_hmac('sha256', "$b64Header.$b64Payload", $this->secretKey, true);

        return "$b64Header.$b64Payload." . $this->base64UrlEncode($sig);
    }

    public function verifyToken(string $token): ?int
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }

        [$b64Header, $b64Payload, $b64Sig] = $parts;

        $header = json_decode(base64_decode(strtr($b64Header, '-_', '+/'), true) ?: '', true);
        if (!is_array($header) || ($header['alg'] ?? null) !== 'HS256') {
            return null;
        }

        $expectedSig = $this->base64UrlEncode(
            hash_hmac('sha256', "$b64Header.$b64Payload", $this->secretKey, true)
        );
        if (!hash_equals($expectedSig, $b64Sig)) {
            return null;
        }

        $payload = json_decode(base64_decode(strtr($b64Payload, '-_', '+/'), true) ?: '', true);
        if (!is_array($payload) || !isset($payload['sub'], $payload['exp'])) {
            return null;
        }

        if (!is_int($payload['exp']) || $payload['exp'] < time()) {
            return null;
        }

        $sub = filter_var($payload['sub'], FILTER_VALIDATE_INT);
        return ($sub !== false && $sub > 0) ? $sub : null;
    }
}
