<?php
echo 'Hello, ' . $_GET['name'];
print "<p>" . $_POST['comment'] . "</p>";
echo "Search results for $_GET[q]";
echo "<a href='{$_REQUEST['next']}'>back</a>";
echo 'Hello, ' . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
echo "Hello, " . $name;
$total = $price . $_GET['currency'];
