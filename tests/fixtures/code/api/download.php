<?php
readfile('/var/www/files/' . $_GET['file']);
$h = fopen("uploads/" . $_POST['name'], 'r');
unlink($_REQUEST['path']);
$text = file_get_contents('/var/www/docs/' . $_GET['doc']);
readfile('/var/www/files/' . basename($_GET['file']));
$h = fopen('uploads/report.csv', 'r');
$page = file_get_contents('https://example.com/feed.xml');
