<?php
session_start();
$hash = md5($_POST['password']);
$stmt = $pdo->prepare('SELECT id FROM users WHERE email = ? AND password = ?');
$stmt->execute([$_POST['email'], $hash]);
if ($row = $stmt->fetch()) {
    $_SESSION['user_id'] = $row['id'];
}
