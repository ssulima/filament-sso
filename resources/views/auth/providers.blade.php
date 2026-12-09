@php
    $translate = static fn (mixed $message): mixed => \Ssulima\FilamentSso\Services\SsoTranslator::fromDeferred($message) ?? $message;
@endphp

@if (session('sso_error'))
    <x-filament::callout
        color="danger"
        icon="heroicon-o-exclamation-circle"
        :description="$translate(session('sso_error'))"
    />
@endif

@if (session('sso_notice'))
    <x-filament::callout
        color="info"
        icon="heroicon-o-information-circle"
        :description="$translate(session('sso_notice'))"
    />
@endif

@if ($providers !== [])
    <details class="mt-4" style="display: block; width: 100%;">
        <summary class="cursor-pointer text-sm text-gray-500 hover:text-gray-700" style="display: block; width: 100%; text-align: center;">
            {{ $loginMethodsLabel }}
        </summary>

        <div class="space-y-2" style="width: 100%; margin-top: 1.5rem;">
            @foreach ($providers as $provider)
                <x-filament::button
                    :href="$provider['url']"
                    tag="a"
                    :color="$provider['color']"
                    :icon="$provider['icon']"
                    outlined
                    size="lg"
                    :class="trim('fi-sso-button fi-sso-button-'.$provider['key'].' '.$provider['css_class'])"
                    :attributes="new \Illuminate\View\ComponentAttributeBag(['data-sso-provider' => $provider['key']])"
                    style="width: 100%;"
                >
                    @if ($provider['icon_url'])
                        <img src="{{ $provider['icon_url'] }}" alt="" class="fi-sso-button-icon" style="height: 1.25rem; width: 1.25rem; display: inline-block;">
                    @endif

                    {{ $provider['label'] }}
                </x-filament::button>
            @endforeach
        </div>
    </details>
@endif
