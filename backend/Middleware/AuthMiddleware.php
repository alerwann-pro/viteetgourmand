<?php

namespace App\Middleware;

use App\Repository\Users\UserRepositoryInterface;
use App\Services\JwtService;

class AuthMiddleware
{
    private JwtService $jwtService;
    private UserRepositoryInterface $userRepo;

    public function __construct(JwtService $jwtService, UserRepositoryInterface $userRepo)
    {
        $this->jwtService = $jwtService;
        $this->userRepo = $userRepo;
    }


    public function handle(): int
    {

        $headers = array_change_key_case(getallheaders(), CASE_LOWER);
        $authHeader = $headers['authorization'] ?? '';


        if (!preg_match('/Bearer\s(\S+)/', $authHeader, $matches)) {
            http_response_code(401);
            echo json_encode(["error" => "Token manquant ou format invalide."]);
            exit;
        }

        $token = $matches[1];

        // Validation du JWT via le service
        $userId = $this->jwtService->verifyToken($token);

        if (!$userId) {
            http_response_code(401);
            echo json_encode(["error" => "Token invalide ou expiré."]);
            exit;
        }

        return (int) $userId;
    }




    public  function authenticate(): object
    {
        $userId = $this->handle();
        $user = $this->userRepo->findById($userId);

        if ($user === null) {
            http_response_code(401);
            echo json_encode(['error' => 'Utilisateur introuvable.']);
            exit;
        }

        if (!$user->getIsActif()) {
            http_response_code(403);
            echo json_encode(['error' => 'Compte inactif.']);
            exit;
        }

        return $user;
    }

    public  function  authorizedRoles(object $user, array $allowedRoleIds): void
    {
        $roleId = (int) $user->getRoleId();

        if (!in_array($roleId, $allowedRoleIds, true)) {
            http_response_code(403);
            echo json_encode(['error' => 'Accès refusé.']);
            exit;
        }
    }
    public function authenticateAndAuthorized(array $allowedRoleIds): void
    {
        $user = $this->authenticate();
        $this->authorizedRoles($user, $allowedRoleIds);
    }
}
