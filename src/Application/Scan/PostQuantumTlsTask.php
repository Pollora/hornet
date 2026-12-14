<?php

declare(strict_types=1);

namespace Pollora\Hornet\Application\Scan;

use Pollora\Hornet\Domain\Audit\Finding;
use Pollora\Hornet\Domain\Audit\Severity;
use Pollora\Hornet\Domain\I18n\Message;
use Pollora\Hornet\Domain\Scan\Pins;
use Pollora\Hornet\Domain\Tls\TlsAnswer;
use Pollora\Hornet\Domain\Tls\TlsGroup;
use Pollora\Hornet\Domain\Tls\TlsProbe;

/**
 * Asks the home address whether a visitor can use the hybrid post-quantum key exchange X25519MLKEM768, which protects
 * what is recorded today from being decrypted later. It measures what answers to the public name as the server sees it
 * (often a CDN), and that the group is accepted, not that it is preferred.
 *
 * A refusal only counts when the same question with X25519 is answered: without TLS 1.3, both are turned down.
 *
 * @internal
 */
final readonly class PostQuantumTlsTask implements ScanTask
{
    public const string ID = 'post-quantum-tls';

    /**
     * @param  string  $home  the address of the home page
     * @param  bool  $production  a site that is not in production is not judged, and not asked
     */
    public function __construct(
        private TlsProbe $probe,
        private string $home,
        private bool $production,
    ) {}

    public function id(): string
    {
        return self::ID;
    }

    public function run(?Pins $pinned, bool $repin): TaskResult
    {
        return new TaskResult($this->finding());
    }

    private function finding(): Finding
    {
        if (! $this->production) {
            return Finding::pass(self::ID, Message::of('Not a production site: not judged.'));
        }

        $address = parse_url($this->home);

        if (! is_array($address) || strtolower($address['scheme'] ?? '') !== 'https' || ($address['host'] ?? '') === '') {
            return Finding::unknown(self::ID, Message::of('The home address is not HTTPS: there is no key exchange to judge.'));
        }

        $host = $address['host'];
        $port = $address['port'] ?? 443;
        $answer = $this->probe->offer($host, $port, TlsGroup::X25519MLKEM768);

        if ($answer === TlsAnswer::Accepted) {
            return Finding::pass(self::ID, Message::of('The site accepts the post-quantum key exchange X25519MLKEM768.'));
        }

        if ($answer === TlsAnswer::Unreachable) {
            return Finding::unknown(self::ID, Message::of('No connection to the site could be opened from the server (DNS, a firewall, a proxy): its key exchange was not seen.'));
        }

        if ($answer === TlsAnswer::Refused && $this->probe->offer($host, $port, TlsGroup::X25519) === TlsAnswer::Accepted) {
            return Finding::fail(
                self::ID,
                Severity::Info,
                Message::of('The site does not accept the post-quantum key exchange X25519MLKEM768: what is recorded on the network today could be decrypted later.'),
                [],
                Message::of('With a CDN, check its post-quantum setting. Otherwise the web server needs a TLS library that has X25519MLKEM768 (OpenSSL 3.5 or later), with that group turned on.'),
            );
        }

        return Finding::unknown(self::ID, Message::of('The site did not answer as expected (no TLS 1.3, a connection cut short, something in the way): its key exchange was not judged.'));
    }
}
