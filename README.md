# Alphavel Auth Package

High-performance JWT authentication with Swoole Table blacklist caching.

## Installation

```bash
composer require alphavel/auth
```

## Configuration

```bash
php alphavel vendor:publish --tag=auth-config
```

Add to `.env`:

```env
JWT_SECRET=your-secret-key-here
JWT_TTL=60
JWT_REFRESH_TTL=20160
```

## Usage

### Basic Authentication

```php
// Login
$credentials = ['email' => 'user@example.com', 'password' => 'password'];

if (Auth::attempt($credentials)) {
    $token = Auth::token();
    return response()->json(['token' => $token]);
}

// Get authenticated user
$user = Auth::user();

// Check authentication
if (Auth::check()) {
    // User is authenticated
}

// Logout
Auth::logout();
```

### Protect Routes

```php
$router->middleware('auth')->group(function ($router) {
    $router->get('/profile', [ProfileController::class, 'show']);
    $router->put('/profile', [ProfileController::class, 'update']);
});
```

### User Model

```php
use Alphavel\Auth\Contracts\Authenticatable;

class User implements Authenticatable
{
    public function getAuthIdentifier()
    {
        return $this->id;
    }
    
    public function getAuthPassword()
    {
        return $this->password;
    }
}
```

## Performance

- **Token Validation:** < 0.001ms (Swoole Table blacklist)
- **Overhead:** < 0.1%
- **No database** hits for token validation
- **Blacklist capacity:** 100,000 tokens (configurable)

## Laravel Compatibility

Familiar API:
- `Auth::attempt()`
- `Auth::user()`
- `Auth::check()`
- `Auth::id()`
- `Auth::login($user)`
- `Auth::logout()`
- `auth()` helper
- `$request->user()`

## License

MIT
