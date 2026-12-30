<?php
// Safe PHP fixture — must produce 0 findings
$name = $_GET['name'] ?? '';
if ($name === 'alice') {
  echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
}
?>
