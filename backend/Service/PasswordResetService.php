<?php

namespace App\Services;

use App\Repository\Auth\AuthRepositoryInterface;
use App\Repository\Users\UserRepositoryInterface;

class PasswordResetService
{
    private UserRepositoryInterface $userRepo;
    private AuthRepositoryInterface $authRepo;
    private JwtService $jwtService;
    private MailerService $mailer;
    private string $frontendResetBaseUrl;

    public function __construct(
        UserRepositoryInterface $userRepo,
        AuthRepositoryInterface $authRepo,
        JwtService $jwtService,
        MailerService $mailer,
        string $frontendResetBaseUrl = 'http://localhost:5173/reinit/'
    ) {
        $this->userRepo = $userRepo;
        $this->authRepo = $authRepo;
        $this->jwtService = $jwtService;
        $this->mailer = $mailer;
        $this->frontendResetBaseUrl = rtrim($frontendResetBaseUrl, '/') . '/';
    }

    public function createResetToken(string $email): ?string
    {
        $user = $this->userRepo->findByEmail($email);
        if ($user === null) {
            return null;
        }

        $userId = (int) $user->getUtilisateurId();
        $resetData = $this->authRepo->getOne($email);

        if ($resetData && $resetData->getTentative() >= 3) {
            throw new \RuntimeException('Trop de demandes de réinitialisation. Veuillez réessayer plus tard.');
        }

        $token = $this->jwtService->generateToken($userId);

        if ($resetData) {
            $this->authRepo->update_reset_token($userId, $token);
        } else {
            $this->authRepo->create($userId, $token);
        }

        $this->mailer->sendPasswordResetEmail($this->frontendResetBaseUrl . $token);

        return $token;
    }

    public function verifyResetToken(string $token): ?int
    {
        return $this->jwtService->verifyToken($token);
    }

    public function updatePassword(string $token, string $newPlainPassword): bool
    {
        // 1. Vérification cryptographique du JWT du token de réinit
        $userId = $this->jwtService->verifyToken($token);
        if (!$userId) {
            return false;
        }

        // 2. Hashage et mise à jour via le repository user
        $newPasswordHash = password_hash($newPlainPassword, PASSWORD_DEFAULT);
        // $this->userRepo->updatePassword($userId, $newPasswordHash);

        // 3. Suppression du token de réinitialisation utilisé
        $this->authRepo->delete_reset_token($userId);

        return true;
    }
}
