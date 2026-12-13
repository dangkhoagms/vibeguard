<?php
ini_set('display_errors', 1);
$conn = mysqli_connect('localhost', 'app', getenv('DB_PASS'), 'shop');

$sql = "SELECT * FROM products WHERE id = " . $_GET['id'];
$result = mysqli_query($conn, $sql);

include $_GET['page'] . '.php';
