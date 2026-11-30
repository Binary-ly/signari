import { defineConfig } from 'vite';
import laravel from 'laravel-vite-plugin';
import tailwindcss from '@tailwindcss/vite';

// No `fonts:` here. The plugin's font helpers fetch from a font CDN; the
// typeface (Instrument Sans) is vendored in public/fonts/instrument-sans/ and
// imported by resources/css/app.css, so nothing is fetched from another origin.
export default defineConfig({
    plugins: [
        laravel({
            input: ['resources/css/app.css', 'resources/js/app.js'],
            refresh: true,
        }),
        tailwindcss(),
    ],
    server: {
        watch: {
            ignored: ['**/storage/framework/views/**'],
        },
    },
});
