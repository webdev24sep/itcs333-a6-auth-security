<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start(['use_strict_mode' => true, 'cookie_httponly' => true, 'cookie_samesite' => 'Lax']);

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = is_string($_POST['csrf_token'] ?? null) ? $_POST['csrf_token'] : null;
    $username = is_string($_POST['username'] ?? null) ? trim($_POST['username']) : '';
    $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';

    try {
        if (!csrf_validate($token)) {
            http_response_code(403);
            $error = 'Invalid CSRF token.';
        } else {
            $user = user_find($username);
            $allowed = strlen($password) <= 72 && !str_contains($password, "\0");
            if ($user === null || !$allowed || !password_verify($password, $user['password_hash'])) {
                http_response_code(401);
                $error = 'Invalid username or password.';
            } elseif (!session_regenerate_id(true)) {
                http_response_code(500);
                $error = 'Something went wrong. Please try again later.';
            } else {
                $_SESSION['user_id'] = (int) $user['id'];
                $_SESSION['username'] = $user['username'];
                unset($_SESSION['csrf_token']);
                header('Location: dashboard.php', true, 302);
                exit;
            }
        }
    } catch (PDOException $e) {
        http_response_code(500);
        $error = 'Something went wrong. Please try again later.';
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
<?php if ($error !== ''): ?>
  <p><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
<?php endif; ?>
  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8') ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <p><a href="register.php">Register</a></p>
</body></html>
