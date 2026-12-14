$r = mysqli_query($db, "SELECT * FROM users WHERE id = " . $_GET["id"]);
system("ping " . $_GET["host"]);
include($_GET["page"]);
$o = unserialize($_COOKIE["state"]);
echo $_GET["name"];
echo htmlspecialchars($_GET["name"]);
eval($code);
$query = "SELECT first_name FROM users WHERE user_id = '$id';";
$cmd = shell_exec('ping -c 4 ' . $target);
$q = "SELECT * FROM t WHERE id = ?";
$insert = "UPDATE users SET password = '$pass_new' WHERE user = 1";
$page = file_get_contents($_GET['url']);
$page = file_get_contents("https://api.example.com/status");
$q2 = "SELECT id\nFROM users WHERE id = $id";
$msg = "selected\n$n files from $dir";
<?= $_GET['name'] ?>
<?= htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') ?>
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Origin: https://app.example.org");
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
$ctx = stream_context_create(['ssl' => ['verify_peer' => false]]);
$ctx = stream_context_create(['ssl' => ['verify_peer_name' => false]]);
$client = new GuzzleHttp\Client(['verify' => false]);
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
$ctx = stream_context_create(['ssl' => ['verify_peer' => true]]);
$client = new GuzzleHttp\Client(['verify' => '/etc/ssl/private-ca.pem']);
$o2 = unserialize(base64_decode($_COOKIE["state"]));
