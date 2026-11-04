<?php
// Deliberately vulnerable fixture - used by --self-test only.
// Never deploy this. Each line maps to one detection check.

$conn = mysqli_connect("localhost", "root", "SuperSecretPw123!", "shop");

// 1. SQL injection - request data concatenated into a query
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM products WHERE id = $id");

// 2. Reflected XSS - request data echoed without escaping
echo "<h1>Product: " . $_GET['name'] . "</h1>";

// 3. OS command injection
$host = $_GET['host'];
system("ping -c 1 " . $host);

// 4. Path traversal
$file = $_GET['file'];
echo file_get_contents("/var/www/uploads/" . $file);

// 5. Open redirect
header("Location: " . $_GET['next']);

// 6. Hardcoded credentials.
//    Provider-shaped values are injected at test time from
//    tests/fixtures/secret_samples.py so that this repository never contains a
//    string that looks like a live AWS or Stripe credential.
$stripe_secret = "{{STRIPE_LIVE_KEY}}";
$aws_key = "{{AWS_ACCESS_KEY_ID}}";
$aws_secret = "aws_secret_access_key = {{AWS_SECRET_ACCESS_KEY}}";
$db_password = "Tr0ub4dor&3xK9mQ";

// 7. Weak password hashing
$pw_hash = md5($_POST['password']);

// 8. Unrestricted upload
move_uploaded_file($_FILES['doc']['tmp_name'], "/var/www/uploads/" . $_FILES['doc']['name']);

// 9. Unsafe deserialisation
$prefs = unserialize($_COOKIE['prefs']);

// 10. PHP config leak
ini_set('display_errors', 'On');

// 11. Cookie without flags
setcookie("session", $sid, time() + 3600);

// 12. Hardcoded IV
$iv = "1234567890123456";
$enc = openssl_encrypt($data, "AES-128-ECB", $key);
