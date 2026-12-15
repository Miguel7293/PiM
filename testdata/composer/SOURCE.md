# PHP (Packagist) fixture

A minimal Composer project with a hand-written `composer.lock`.
`guzzlehttp/guzzle` 7.4.4, `guzzlehttp/psr7` 2.4.0 (indirect),
`symfony/http-foundation` v5.4.45 (tagged with a leading "v") and
`phpunit/phpunit` 5.6.2 (in `packages-dev`) have known advisories;
`acme/internal` is locked to the branch `dev-main` and must surface as a gap.

`osv.json` is a mini OSV mirror for the `Packagist` ecosystem, transcribed
from the public GitHub/OSV advisories with only the fields PiM reads.
`GHSA-f2wf-25xc-69c9` is fixed in exactly 7.4.4 and must not match.
