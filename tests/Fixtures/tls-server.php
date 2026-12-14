<?php

// A server for one connection on 127.0.0.1: prints its port, reads what is sent, answers with the given bytes (hex).
// Mode "close" closes after them, "slow" sends them one by one with a pause, "hang" keeps the connection open and says no more.

declare(strict_types=1);

[, $hex, $mode] = $argv;

$server = stream_socket_server('tcp://127.0.0.1:0');
echo substr((string) strrchr((string) stream_socket_get_name($server, false), ':'), 1), "\n";

$client = stream_socket_accept($server, 10);
fread($client, 4096);

foreach (str_split((string) hex2bin($hex), $mode === 'slow' ? 1 : 16384) as $part) {
    @fwrite($client, $part);

    if ($mode === 'slow') {
        usleep(50_000);
    }
}

if ($mode === 'hang') {
    sleep(3);
}
