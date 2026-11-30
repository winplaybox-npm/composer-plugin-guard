<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

final class Finding
{
    public function __construct(
        public readonly string $ruleId,
        public readonly Severity $severity,
        public readonly string $message,
        public readonly string $file,
        public readonly ?string $package = null,
        public readonly ?string $version = null,
        public readonly ?string $type = null,
    ) {}

    public function rule(): string
    {
        return Rule::ALL[$this->ruleId]['name'];
    }

    public function category(): string
    {
        return Rule::ALL[$this->ruleId]['category'];
    }

    public function sortKey(): string
    {
        return sprintf('%s|%s|%s|%s', $this->file, $this->package ?? '', $this->ruleId, $this->message);
    }

    /** @return array<string, string> */
    public function toArray(): array
    {
        $out = [
            'ruleId' => $this->ruleId,
            'rule' => $this->rule(),
            'category' => $this->category(),
            'severity' => $this->severity->value,
            'message' => $this->message,
            'file' => $this->file,
        ];
        foreach (['package' => $this->package, 'version' => $this->version, 'type' => $this->type] as $k => $v) {
            if ($v !== null) {
                $out[$k] = $v;
            }
        }

        return $out;
    }
}
