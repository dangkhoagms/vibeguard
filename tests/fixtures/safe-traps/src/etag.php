<?php
$etag = md5($content);
$hash = password_hash($password, PASSWORD_ARGON2ID);
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$_GET['id']]);
