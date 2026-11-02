fx_version 'cerulean'
game 'gta5'

lua54 'yes'

version '0.1.0'

shared_scripts {
    '@ox_lib/init.lua',
    'config/shared.lua',
}

client_scripts {
    'client/main.lua',
    'client/modules/**/*.lua',
}

server_scripts {
    '@oxmysql/lib/MySQL.lua',
    'server/main.lua',
    'server/modules/**/*.lua',
}

files {
    -- Safe: static/NUI assets
    'web/index.html',
    'web/assets/**/*',
    'locales/*.json',

    -- Safe: non-server Lua explicitly loaded as data/runtime content
    'modules/shared/**/*.lua',

    -- Unsafe: server-side implementation exposed to clients
    'server/main.lua',
    'server/modules/**/*.lua',

    -- Unsafe: direct server config exposure
    'server/config.lua',

    -- Unsafe: root-level server-side config exposure
    'sv_config.lua',

    -- Unsafe: root-level server-side implementation exposure
    'sv_main.lua',

    -- Unsafe: root-level server-side implementation exposure
    'server.lua',

    -- Safe: Ambiguous-looking but should still be treated according to actual role
    'client/modules/**/*.lua',
}