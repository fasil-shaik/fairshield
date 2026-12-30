<?php
/*
  Edge-case control: multiline comment containing dangerous patterns
  must not produce false positives:
  unserialize($_GET['payload']);
  system($_GET['cmd']);
*/
echo htmlspecialchars($_GET['ok'] ?? '', ENT_QUOTES, 'UTF-8');
