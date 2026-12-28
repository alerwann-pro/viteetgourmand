<?php

namespace App\Services;

use App\Repository\Users\UserRepositoryInterface;

class AuthService
{
    private UserRepositoryInterface $userRepo;
    private JwtService $jwtService;

    public function __construct(UserRepositoryInterface $userRepo, JwtService $jwtService)
    {
        $this->userRepo = $userRepo;
        $this->jwtService = $jwtService;
    }

    public function login(string $email, string $plainPassword): array
    {
        $user = $this->userRepo->findByEmail($email);

        if (!$user || !password_verify($plainPassword, $user->getPasswordHash())) {
            return ['success' => false, 'error' => 'INVALID_CREDENTIALS', 'code' => 401];
        }

        if (!$user->getIsActif()) {
            return ['success' => false, 'error' => 'ACCOUNT_INACTIVE', 'code' => 403];
        }

        $token = $this->jwtService->generateToken($user->getUtilisateurID());

        return [
            'success' => true,
            'token' => $token,
            'user' => [
                'id' => $user->getUtilisateurID(),
                'email' => $user->getEmail(),
                'prenom' => $user->getPrenom(),
                'nom' => $user->getNom(),
                'role' => $user->getRoleNom(),
            ],
            'code' => 200,
        ];
    }

    public function newUser(int $userId): array
    {
        return [
            'success' => true,
            'token' => $this->jwtService->generateToken($userId),
            'code' => 200,
        ];
    }
}
