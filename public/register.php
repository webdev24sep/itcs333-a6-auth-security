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
        } elseif ($username === '' || strlen($username) > 50 || str_contains($username, "\0") || preg_match('//u', $username) !== 1) {
            http_response_code(422);
            $error = 'Username must be 1 to 50 characters long.';
        } elseif (strlen($password) < 8 || strlen($password) > 72 || str_contains($password, "\0")) {
            http_response_code(422);
            $error = 'Password must be 8 to 72 bytes long.';
        } elseif (user_create($username, $password)) {
            header('Location: login.php', true, 302);
            exit;
        } elseif (user_find($username) !== null) {
            http_response_code(409);
            $error = 'That username is already taken.';
        } else {
            http_response_code(500);
            $error = 'Something went wrong. Please try again later.';
        }
    } catch (PDOException $e) {
        http_response_code(500);
        $error = 'Something went wrong. Please try again later.';
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
<?php if ($error !== ''): ?>
  <p><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
<?php endif; ?>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8') ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <p><a href="login.php">Login</a></p>
</body></html>
