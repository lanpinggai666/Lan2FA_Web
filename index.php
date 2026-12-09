<?php
declare(strict_types=1);

define('LAN2FA_ROOT', __DIR__);

require_once LAN2FA_ROOT . '/app/bootstrap.php';

use Lan2FA\Controllers\AccountController;
use Lan2FA\Controllers\AdminController;
use Lan2FA\Controllers\ApiController;
use Lan2FA\Controllers\AuthController;
use Lan2FA\Controllers\OAuthServerController;
use Lan2FA\Controllers\WebController;
use Lan2FA\Core\Router;

$router = new Router();

// --- Web Application Shell ---
$router->get('/', static fn () => WebController::index());
$router->get('/api/web/bootstrap', static fn () => WebController::bootstrap());

// --- Web Authentication (Email OTP, Password, Google/Microsoft OAuth, Captcha Gate, Password/Lock Reset) ---
$router->post('/api/web/auth/email/send', static fn () => AuthController::sendEmailOtp());
$router->post('/api/web/auth/email/verify', static fn () => AuthController::verifyEmailOtp());
$router->post('/api/web/auth/password', static fn () => AuthController::passwordLogin());
$router->post('/api/web/auth/captcha-verify', static fn () => AuthController::verifyCaptchaGate());
$router->post('/api/web/auth/logout', static fn () => AuthController::logout());
$router->get('/forget', static fn () => AuthController::forgetPage());
$router->post('/api/web/auth/forget/send', static fn () => AuthController::forgetSendOtp());
$router->post('/api/web/auth/forget/verify', static fn () => AuthController::forgetVerifyOtp());
$router->post('/api/web/auth/forget/prepare-vault', static fn () => AuthController::forgetPrepareVault());
$router->post('/api/web/auth/forget/reset', static fn () => AuthController::forgetReset());

$router->get('/auth/google', static fn () => AuthController::oauthRedirect('google'));
$router->get('/auth/google/callback', static fn () => AuthController::oauthCallback('google'));
$router->get('/auth/microsoft', static fn () => AuthController::oauthRedirect('microsoft'));
$router->get('/auth/microsoft/callback', static fn () => AuthController::oauthCallback('microsoft'));

// --- OAuth 2.0 + PKCE Provider for Windows Client ---
$router->get('/oauth/authorize', static fn () => OAuthServerController::authorizeGet());
$router->post('/oauth/authorize', static fn () => OAuthServerController::authorizePost());
$router->post('/api/v1/oauth/token', static fn () => OAuthServerController::token());

// --- Windows-Compatible REST API v1 ---
$router->get('/api/v1/health', static fn () => ApiController::health());
$router->get('/api/v1/auth/verify', static fn () => ApiController::verify());
$router->post('/api/v1/auth/revoke', static fn () => ApiController::revoke());
$router->get('/api/v1/vault', static fn () => ApiController::getVault());
$router->put('/api/v1/vault', static fn () => ApiController::putVault());

// --- Web Account Management (API Keys, Active Sessions, Account Password & OAuth Binding) ---
$router->get('/api/web/api-keys', static fn () => AccountController::listApiKeys());
$router->post('/api/web/api-keys', static fn () => AccountController::createApiKey());
$router->delete('/api/web/api-keys/{id}', static fn (array $p) => AccountController::revokeApiKey($p));
$router->get('/api/web/sessions', static fn () => AccountController::listSessions());
$router->delete('/api/web/sessions/{id}', static fn (array $p) => AccountController::revokeSession($p));
$router->post('/api/web/account/password', static fn () => AccountController::setOrChangePassword());
$router->delete('/api/web/account/identities/{provider}', static fn (array $p) => AccountController::unbindIdentity($p));

// --- Admin Console ---
$router->get('/admin', static fn () => AdminController::index());
$router->post('/api/admin/settings', static fn () => AdminController::saveSettings());
$router->post('/api/admin/smtp/test', static fn () => AdminController::testSmtp());
$router->post('/api/admin/upgrade', static fn () => AdminController::runUpgrade());

$router->dispatch();
