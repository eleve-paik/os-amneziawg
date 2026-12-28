<?php
/**
 * Standalone PHP CLI validation test suite for OPNsense\Amneziawg\Server and Client models.
 * Runs without requiring Phalcon or OPNsense runtime installed.
 * Run with: php tests/test_validation.php
 */

declare(strict_types=1);

namespace OPNsense\Base\Messages {
    class Message
    {
        private string $text;
        private string $field;

        public function __construct(string $text, string $field = '')
        {
            $this->text = $text;
            $this->field = $field;
        }

        public function getMessage(): string
        {
            return $this->text;
        }

        public function getField(): string
        {
            return $this->field;
        }
    }

    class MessageCollection implements \Countable, \IteratorAggregate
    {
        /** @var Message[] */
        private array $items = [];

        public function appendMessage(Message $msg): void
        {
            $this->items[] = $msg;
        }

        public function count(): int
        {
            return count($this->items);
        }

        public function getIterator(): \Traversable
        {
            return new \ArrayIterator($this->items);
        }

        /** @return array<string, string[]> */
        public function byField(): array
        {
            $out = [];
            foreach ($this->items as $m) {
                $out[$m->getField()][] = $m->getMessage();
            }
            return $out;
        }
    }
}

namespace OPNsense\Base {
    use OPNsense\Base\Messages\MessageCollection;

    class BaseModel
    {
        /** @var array<string, mixed> */
        private array $dynamicProps = [];

        public function __get(string $name)
        {
            return $this->dynamicProps[$name] ?? null;
        }

        public function __set(string $name, $value): void
        {
            $this->dynamicProps[$name] = $value;
        }

        public function performValidation($validateFullModel = false)
        {
            return new MessageCollection();
        }
    }
}

namespace {
    if (!function_exists('gettext')) {
        function gettext(string $msg): string
        {
            return $msg;
        }
    }

    require_once __DIR__ . '/../plugins/net/amneziawg/src/opnsense/mvc/app/models/OPNsense/Amneziawg/Server.php';
    require_once __DIR__ . '/../plugins/net/amneziawg/src/opnsense/mvc/app/models/OPNsense/Amneziawg/Client.php';

    class StubNode
    {
        public string $__reference;
        private array $fields;
        private bool $changed;

        public function __construct(string $ref, array $fields, bool $changed = true)
        {
            $this->__reference = $ref;
            $this->fields = $fields;
            $this->changed = $changed;
        }

        public function isFieldChanged(): bool
        {
            return $this->changed;
        }

        public function __get(string $name): string
        {
            return (string)($this->fields[$name] ?? '');
        }

        public function __set(string $name, $value): void
        {
            $this->fields[$name] = (string)$value;
        }
    }

    class StubList
    {
        /** @var array<string, StubNode> */
        private array $items;

        public function __construct(array $items)
        {
            $this->items = $items;
        }

        public function iterateItems(): \Generator
        {
            foreach ($this->items as $k => $v) {
                yield $k => $v;
            }
        }
    }

    function validKey32(): string
    {
        return base64_encode(str_repeat("\x42", 32));
    }

    function makeServerModel(array $overrides = []): array
    {
        $defaults = [
            'mtu' => '1280',
            'privkey' => validKey32(),
            'pubkey' => validKey32(),
            'jc' => '5',
            'jmin' => '8',
            'jmax' => '80',
            's1' => '56',
            's2' => '56',
            's3' => '56',
            's4' => '56',
            'h1' => '1',
            'h2' => '2',
            'h3' => '3',
            'h4' => '4',
            'i1' => '<b 0xc00000000108010203040506070808090a0b0c0d0e0f1000><t><r 48>',
            'i2' => '',
            'i3' => '',
            'i4' => '',
            'i5' => '',
            'header_protection_key' => validKey32(),
            'content_padding_addition' => '16-96',
            'rekey_after_time' => '100-140',
            'rekey_timeout' => '4-7',
            'reject_after_time' => '170-210',
            'keepalive_timeout' => '9-14',
            'max_handshake_attempts' => '15-20',
            'random_trailers' => '1',
            'disable_cookies' => '1',
        ];
        $node = new StubNode('servers.server.test-uuid', array_merge($defaults, $overrides));
        $mdl = new \OPNsense\Amneziawg\Server();
        $mdl->servers = (object)['server' => new StubList(['test-uuid' => $node])];
        return [$mdl, $node];
    }

    function makeClientModel(array $overrides = []): \OPNsense\Amneziawg\Client
    {
        $defaults = [
            'pubkey' => validKey32(),
            'psk' => validKey32(),
            'privkey' => '',
            'keepalive' => '15-30',
        ];
        $node = new StubNode('clients.client.peer-uuid', array_merge($defaults, $overrides));
        $mdl = new \OPNsense\Amneziawg\Client();
        $mdl->clients = (object)['client' => new StubList(['peer-uuid' => $node])];
        return $mdl;
    }

    $passed = 0;
    $failed = 0;

    function assertTrue(bool $cond, string $label): void
    {
        global $passed, $failed;
        if ($cond) {
            $passed++;
            echo "ok - {$label}\n";
        } else {
            $failed++;
            fwrite(STDERR, "FAIL - {$label}\n");
        }
    }

    // 1. Gold-standard AWG 3.1 config must validate cleanly
    [$mdl] = makeServerModel();
    assertTrue(count($mdl->performValidation(true)) === 0, 'gold standard AWG 3.1 config passes');

    // 2. Truncated keys rejected
    [$mdl] = makeServerModel(['privkey' => 'AAAA', 'header_protection_key' => 'short']);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.privkey']), 'truncated privkey rejected');
    assertTrue(isset($errs['servers.server.test-uuid.header_protection_key']), 'truncated HPK rejected');

    // 3. Jmin >= Jmax and Jmax > MTU rejected
    [$mdl] = makeServerModel(['jc' => '4', 'jmin' => '80', 'jmax' => '80']);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.jmax']), 'Jmin == Jmax rejected (prevents fastrandn(0))');

    [$mdl] = makeServerModel(['mtu' => '1280', 'jc' => '4', 'jmin' => '8', 'jmax' => '1300']);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.jmax']), 'Jmax > MTU rejected');

    // 4. RandomTrailers=0 packet size collision S2 == S1 + 56 rejected
    [$mdl] = makeServerModel(['random_trailers' => '0', 's1' => '20', 's2' => '76', 's3' => '20', 's4' => '20']);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.s2']), 'S2 == S1 + 56 collision rejected when RandomTrailers=0');

    // 5. RandomTrailers=1 with mismatched S1-S4 + ranged H1-H3 rejected; equal S1-S4 or single H1-H3 allowed
    [$mdl] = makeServerModel([
        'random_trailers' => '1',
        's1' => '24', 's2' => '32', 's3' => '24', 's4' => '40',
        'h1' => '1000-2000', 'h2' => '3000-4000', 'h3' => '5000-6000', 'h4' => '7000-8000',
    ]);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.s4']), 'mismatched S1-S4 + ranged H1-H3 rejected with RandomTrailers=1');

    [$mdl] = makeServerModel([
        'random_trailers' => '1',
        's1' => '24', 's2' => '32', 's3' => '24', 's4' => '40',
        'h1' => '1', 'h2' => '2', 'h3' => '3', 'h4' => '4',
    ]);
    assertTrue(count($mdl->performValidation(true)) === 0, 'single H1-H4 with RandomTrailers=1 allowed');

    // 6. Overlapping H1-H4 rejected & H1=0 rejected
    [$mdl] = makeServerModel(['h1' => '100-300', 'h2' => '250-400', 'h3' => '500', 'h4' => '600']);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.h2']), 'overlapping H1/H2 ranges rejected');

    [$mdl] = makeServerModel(['h1' => '0', 'h2' => '2', 'h3' => '3', 'h4' => '4']);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.h1']), 'H1=0 rejected');

    // 7. HPK requires S1-S4 >= 12
    [$mdl] = makeServerModel(['s1' => '8', 's2' => '8', 's3' => '8', 's4' => '8']);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.s1']) && isset($errs['servers.server.test-uuid.s4']), 'HPK with S < 12 rejected');

    // 8. Timing inversion: RejectAfterTime <= RekeyAfterTime + KeepaliveTimeout + RekeyTimeout rejected
    [$mdl] = makeServerModel([
        'rekey_after_time' => '170-200',
        'reject_after_time' => '180-210',
        'keepalive_timeout' => '10',
        'rekey_timeout' => '5',
    ]);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.reject_after_time']), 'RejectAfterTime <= RekeyAfterTime.Hi + Keepalive + RekeyTimeout rejected');

    // 9. CPS <c> rejected, HTML-encoded brackets rejected WITHOUT mutating model
    [$mdl] = makeServerModel(['i1' => '<b 0xc000><c><r 32>']);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.i1']), 'CPS <c> tag rejected');

    $encodedCps = '&lt;b 0xc000&gt;&lt;t&gt;&lt;r 32&gt;';
    [$mdl, $node] = makeServerModel(['i1' => $encodedCps]);
    $errs = $mdl->performValidation(true)->byField();
    assertTrue(isset($errs['servers.server.test-uuid.i1']), 'HTML-encoded CPS rejected');
    assertTrue($node->i1 === $encodedCps, 'performValidation does not mutate model field');

    // 10. Client keepalive range & key validation
    $cmdl = makeClientModel(['keepalive' => '15-30']);
    assertTrue(count($cmdl->performValidation(true)) === 0, 'valid client keepalive range passes');

    $cmdl = makeClientModel(['keepalive' => '30-15', 'psk' => 'not-32-bytes']);
    $errs = $cmdl->performValidation(true)->byField();
    assertTrue(isset($errs['clients.client.peer-uuid.keepalive']), 'inverted client keepalive range rejected');
    assertTrue(isset($errs['clients.client.peer-uuid.psk']), 'invalid client PSK rejected');

    $cmdl = makeClientModel(['keepalive' => '15-abc']);
    $errs = $cmdl->performValidation(true)->byField();
    assertTrue(isset($errs['clients.client.peer-uuid.keepalive']), 'non-numeric upper bound keepalive 15-abc rejected');

    $cmdl = makeClientModel(['keepalive' => '15-20-30']);
    $errs = $cmdl->performValidation(true)->byField();
    assertTrue(isset($errs['clients.client.peer-uuid.keepalive']), '3-part keepalive 15-20-30 rejected');

    // 11. Duplicate ListenPort across enabled instances rejected, disabled duplicate allowed
    $n1 = new StubNode('servers.server.u1', [
        'enabled' => '1', 'port' => '51860', 'mtu' => '1280', 'privkey' => validKey32(), 'pubkey' => validKey32(),
    ], false);
    $n2 = new StubNode('servers.server.u2', [
        'enabled' => '1', 'port' => '51860', 'mtu' => '1280', 'privkey' => validKey32(), 'pubkey' => validKey32(),
    ], true);
    $dupMdl = new \OPNsense\Amneziawg\Server();
    $dupMdl->servers = (object)['server' => new StubList(['u1' => $n1, 'u2' => $n2])];
    $errs = $dupMdl->performValidation(false)->byField();
    assertTrue(isset($errs['servers.server.u2.port']), 'duplicate ListenPort across enabled instances rejected even on partial validation');

    $n2->enabled = '0';
    $errs = $dupMdl->performValidation(true)->byField();
    assertTrue(!isset($errs['servers.server.u2.port']), 'duplicate ListenPort on disabled instance allowed');

    echo "\nRan " . ($passed + $failed) . " PHP validation tests: {$passed} passed, {$failed} failed.\n";
    exit($failed > 0 ? 1 : 0);
}
