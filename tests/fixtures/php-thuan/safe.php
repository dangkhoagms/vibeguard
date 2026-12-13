<?php
session_start();
$stmt = $pdo->prepare('SELECT * FROM users WHERE email = ?');
$stmt->execute([$_POST['email']]);
$user = $stmt->fetch();
if ($user && password_verify($_POST['password'], $user['password'])) {
    session_regenerate_id(true);
    $_SESSION['user_id'] = $user['id'];
}

$finfo = finfo_open(FILEINFO_MIME_TYPE);
$mime = finfo_file($finfo, $_FILES['avatar']['tmp_name']);
if (in_array($mime, ['image/png', 'image/jpeg'], true)) {
    move_uploaded_file($_FILES['avatar']['tmp_name'], '/var/data/avatars/' . bin2hex(random_bytes(16)));
}
echo htmlspecialchars($_GET['q'] ?? '', ENT_QUOTES, 'UTF-8');
