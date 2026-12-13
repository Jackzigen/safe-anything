<?php
header('Location: ' . $_GET['next']);
header("Location: " . $_POST['to']);
header("Location: {$_GET['next']}");
header("location:" . $_REQUEST['u'], true, 302);
header('Location: /login');
header('Location: ' . $base . '/home');
header('Location: https://example.com/?page=' . urlencode($_GET['page']));
