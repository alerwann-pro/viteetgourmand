<?php


$origin = $_SERVER['HTTP_ORIGIN'] ?? '';


if ($origin === 'https://viteetgourmand.vercel.app' || preg_match('/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/', $origin)) {
    header("Access-Control-Allow-Origin: " . $origin);
    // header("Access-Control-Allow-Credentials: true");
    header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
    header("Access-Control-Allow-Headers: Content-Type, Authorization");
}

header("Vary:Origin");
header("Content-Type: application/json; charset=UTF-8");


if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

require_once __DIR__ . '/../../vendor/autoload.php';

require_once __DIR__ . '/../../config/db_init.php';



use App\Repository\Horaire\SqlHoraireRepository;
use App\Controller\HoraireController;

use App\Repository\Auth\SqlAuthRepository;
use App\Services\MailerService;
use App\Middleware\AuthMiddleware;
use App\Repository\Users\SqlUserRepository;
use App\Services\JwtService;

$horaireRepo = new SqlHoraireRepository($pdo);
$controller = new HoraireController($horaireRepo);

$resend = Resend::client(getenv('API_RESEND'));
$mailer = new MailerService($resend);
$authRepo = new SqlAuthRepository($pdo);

$userRepo = new SqlUserRepository($pdo);
$jwtService = new JwtService();
$authMiddleware = new AuthMiddleware($jwtService, $userRepo);


$method = $_SERVER['REQUEST_METHOD'];




switch ($method) {
    case 'GET':
        if (isset($_GET['id'])) {
            $controller->getOne();
        } else {
            $controller->getAll();
        }
        break;
    case 'POST':
        $authMiddleware->authenticateAndAuthorized([1, 3]);
        $controller->updateHoraires();
        break;

    default:

        http_response_code(405);
        echo json_encode(["message" => "Méthode non autorisée."]);
        break;
}
