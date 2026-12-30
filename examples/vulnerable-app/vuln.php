<?php
// DO NOT DEPLOY — Intentionally vulnerable PHP test fixture
$obj = unserialize($_GET['payload']);
include($_POST['template']);
system("ping -c 1 " . $_GET['host']);
move_uploaded_file($_FILES['file']['tmp_name'], "/var/www/uploads/" . $_FILES['file']['name']);
libxml_disable_entity_loader(false);
if ($_GET['token'] == "0e123456") { echo "bypass"; }
echo $_GET['name'];
$sql = "SELECT * FROM users WHERE id = " . $userId;
?>
