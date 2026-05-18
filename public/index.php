<?php
/**
 * PassKeep - Punto de entrada único
 * 
 * Gestor de contraseñas auto-hosteado con PHP + SQLite.
 * Sin JavaScript, todo server-rendered.
 */

// --- Carga inicial ---
require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../src/Crypto.php';
require_once __DIR__ . '/../src/Database.php';
require_once __DIR__ . '/../src/Auth.php';
require_once __DIR__ . '/../src/Export.php';

if (DEBUG) {
    error_reporting(E_ALL);
    ini_set('display_errors', '1');
} else {
    error_reporting(0);
    ini_set('display_errors', '0');
}

Auth::startSession();

// --- Manejo de acciones POST ---
$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    
    try {
        if ($action === 'login') {
            $passphrase = $_POST['passphrase'] ?? '';
            if (empty($passphrase)) {
                $error = 'Debe ingresar la passphrase maestra.';
            } else {
                $result = Auth::login($passphrase);
                if ($result['success']) {
                    header('Location: index.php');
                    exit;
                }
                $error = $result['message'];
            }
        } elseif ($action === 'logout') {
            Auth::logout();
            header('Location: index.php');
            exit;
        } elseif ($action === 'create' && Auth::isAuthenticated()) {
            if (!Auth::verifyCsrfToken($_POST['csrf_token'] ?? '')) {
                $error = 'Token CSRF inválido.';
            } else {
                $name = trim($_POST['name'] ?? '');
                $url = trim($_POST['url'] ?? '');
                $username = trim($_POST['username'] ?? '');
                $plainPassword = $_POST['password'] ?? '';
                $notes = trim($_POST['notes'] ?? '');
                
                if (empty($name) || empty($plainPassword)) {
                    $error = 'El nombre y la contraseña son obligatorios.';
                } else {
                    $key = Auth::getEncryptionKey();
                    $encrypted = Crypto::encrypt($plainPassword, $key);
                    Database::createPassword($name, $url, $username, $encrypted, $notes);
                    $success = 'Contraseña guardada correctamente.';
                }
            }
        } elseif ($action === 'update' && Auth::isAuthenticated()) {
            if (!Auth::verifyCsrfToken($_POST['csrf_token'] ?? '')) {
                $error = 'Token CSRF inválido.';
            } else {
                $id = (int)($_POST['id'] ?? 0);
                $name = trim($_POST['name'] ?? '');
                $url = trim($_POST['url'] ?? '');
                $username = trim($_POST['username'] ?? '');
                $plainPassword = $_POST['password'] ?? '';
                $notes = trim($_POST['notes'] ?? '');
                
                if ($id <= 0 || empty($name)) {
                    $error = 'Datos inválidos.';
                } else {
                    $key = Auth::getEncryptionKey();
                    
                    if (!empty($plainPassword)) {
                        $encrypted = Crypto::encrypt($plainPassword, $key);
                    } else {
                        $existing = Database::getPassword($id);
                        if ($existing) {
                            $encrypted = $existing['password'];
                        } else {
                            $error = 'Contraseña no encontrada.';
                        }
                    }
                    
                    if (empty($error)) {
                        Database::updatePassword($id, $name, $url, $username, $encrypted, $notes);
                        $success = 'Contraseña actualizada correctamente.';
                    }
                }
            }
        } elseif ($action === 'delete' && Auth::isAuthenticated()) {
            if (!Auth::verifyCsrfToken($_POST['csrf_token'] ?? '')) {
                $error = 'Token CSRF inválido.';
            } else {
                $id = (int)($_POST['id'] ?? 0);
                if ($id > 0) {
                    Database::deletePassword($id);
                    $success = 'Contraseña eliminada.';
                }
            }
        } elseif ($action === 'export' && Auth::isAuthenticated()) {
            if (!Auth::verifyCsrfToken($_POST['csrf_token'] ?? '')) {
                $error = 'Token CSRF inválido.';
            } else {
                $exportPassphrase = $_POST['export_passphrase'] ?? '';
                $key = Auth::getEncryptionKey();
                $result = Export::export($key, $exportPassphrase ?: null);
                header('Content-Type: application/json');
                header('Content-Disposition: attachment; filename="' . $result['filename'] . '"');
                echo $result['data'];
                exit;
            }
        } elseif ($action === 'import' && Auth::isAuthenticated()) {
            if (!Auth::verifyCsrfToken($_POST['csrf_token'] ?? '')) {
                $error = 'Token CSRF inválido.';
            } elseif (!isset($_FILES['import_file']) || $_FILES['import_file']['error'] !== UPLOAD_ERR_OK) {
                $error = 'Error al subir el archivo.';
            } else {
                $fileContent = file_get_contents($_FILES['import_file']['tmp_name']);
                $exportPassphrase = $_POST['import_passphrase'] ?? '';
                $key = Auth::getEncryptionKey();
                $result = Export::import($fileContent, $key, $exportPassphrase ?: null);
                if ($result['success']) {
                    $success = $result['message'];
                } else {
                    $error = $result['message'];
                }
            }
        } elseif ($action === 'generate' && Auth::isAuthenticated()) {
            $_SESSION['generated_password'] = Crypto::generatePassword();
        } elseif ($action === 'clear_generated' && Auth::isAuthenticated()) {
            unset($_SESSION['generated_password']);
        } elseif ($action === 'toggle_theme') {
            $theme = $_COOKIE['passkeep_theme'] ?? 'auto';
            $newTheme = ($theme === 'dark') ? 'light' : 'dark';
            setcookie('passkeep_theme', $newTheme, time() + 365 * 86400, '/');
            header('Location: index.php');
            exit;
        }
    } catch (Exception $e) {
        $error = 'Error: ' . $e->getMessage();
    }
    
    if (!isset($_GET['view']) && !isset($_GET['action'])) {
        $query = '';
        if (!empty($error)) $query = '?error=' . urlencode($error);
        elseif (!empty($success)) $query = '?success=' . urlencode($success);
        header('Location: index.php' . $query);
        exit;
    }
}

// --- Mensajes desde query string ---
if (empty($error) && isset($_GET['error'])) {
    $error = $_GET['error'];
}
if (empty($success) && isset($_GET['success'])) {
    $success = $_GET['success'];
}

// --- Tema ---
$theme = $_COOKIE['passkeep_theme'] ?? 'auto';
$isDark = ($theme === 'dark');
$themeAttr = ($theme === 'auto') ? '' : 'data-theme="' . $theme . '"';

// --- Renderizado ---
?><!DOCTYPE html>
<html lang="es"<?= $themeAttr ?>>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PassKeep - Gestor de Contraseñas</title>
    <meta name="description" content="PassKeep - Gestor de contraseñas auto-hosteado.">
    <link rel="stylesheet" href="../assets/style.css">
</head>
<body>

<?php if (Auth::isAuthenticated()): ?>

<header class="header">
    <div class="header-title"><span>🔐</span> PassKeep</div>
    <div class="header-actions">
        <form method="post" action="index.php" style="display:inline;">
            <input type="hidden" name="action" value="toggle_theme">
            <div class="toggle-wrap">
                <span>🌙</span>
                <input type="checkbox" id="theme-toggle" class="toggle-checkbox" 
                       onchange="this.form.submit()" <?= $isDark ? 'checked' : '' ?>>
                <label for="theme-toggle" class="toggle-label"></label>
                <span>☀️</span>
            </div>
        </form>
        <form method="post" action="index.php" style="display:inline;">
            <input type="hidden" name="action" value="logout">
            <button type="submit" class="btn btn-secondary btn-sm">🔒 Cerrar sesión</button>
        </form>
    </div>
</header>

<main class="main">
    <div class="container">
        
        <?php if ($error): ?>
            <div class="alert alert-error"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>
        
        <?php if ($success): ?>
            <div class="alert alert-success"><?= htmlspecialchars($success, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>
        
        <?php if (isset($_SESSION['generated_password'])): ?>
            <div class="alert alert-info">
                <strong>🔑 Contraseña generada:</strong>
                <span class="password-display" style="display:inline-block;margin-top:0.375rem;">
                    <?= htmlspecialchars($_SESSION['generated_password'], ENT_QUOTES, 'UTF-8') ?>
                </span>
                <form method="post" action="index.php" style="display:inline;margin-left:0.5rem;">
                    <input type="hidden" name="action" value="clear_generated">
                    <button type="submit" class="btn btn-sm btn-secondary">✕</button>
                </form>
            </div>
        <?php endif; ?>
        
        <!-- Vista detalle -->
        <?php if (isset($_GET['view'], $_GET['id']) && $_GET['view'] === 'detail'): 
            $detailId = (int)$_GET['id'];
            $detailPw = Database::getPassword($detailId);
        ?>
        
            <?php if (!$detailPw): ?>
                <div class="alert alert-error">Contraseña no encontrada.</div>
            <?php else: 
                $detailKey = Auth::getEncryptionKey();
                $detailDecrypted = Crypto::decrypt($detailPw['password'], $detailKey);
            ?>
            <div class="card">
                <div class="card-header">
                    <h2 class="card-title">🔍 <?= htmlspecialchars($detailPw['name'], ENT_QUOTES, 'UTF-8') ?></h2>
                    <div class="flex gap-1">
                        <a href="index.php?edit=<?= $detailId ?>" class="btn btn-primary btn-sm">✏️ Editar</a>
                        <a href="index.php" class="btn btn-secondary btn-sm">← Volver</a>
                    </div>
                </div>
                <div class="detail-grid">
                    <?php if (!empty($detailPw['url'])): ?>
                    <div class="detail-item">
                        <div class="detail-label">URL</div>
                        <div class="detail-value">
                            <a href="<?= htmlspecialchars($detailPw['url'], ENT_QUOTES, 'UTF-8') ?>" target="_blank" rel="noopener">
                                <?= htmlspecialchars($detailPw['url'], ENT_QUOTES, 'UTF-8') ?>
                            </a>
                        </div>
                    </div>
                    <?php endif; ?>
                    <?php if (!empty($detailPw['username'])): ?>
                    <div class="detail-item">
                        <div class="detail-label">Usuario</div>
                        <div class="detail-value"><?= htmlspecialchars($detailPw['username'], ENT_QUOTES, 'UTF-8') ?></div>
                    </div>
                    <?php endif; ?>
                    <div class="detail-item">
                        <div class="detail-label">Contraseña</div>
                        <div class="detail-value password-display"><?= htmlspecialchars($detailDecrypted ?: '⚠️ Error al descifrar', ENT_QUOTES, 'UTF-8') ?></div>
                    </div>
                    <?php if (!empty($detailPw['notes'])): ?>
                    <div class="detail-item">
                        <div class="detail-label">Notas</div>
                        <div class="detail-value" style="white-space:pre-wrap;"><?= htmlspecialchars($detailPw['notes'], ENT_QUOTES, 'UTF-8') ?></div>
                    </div>
                    <?php endif; ?>
                </div>
                <div class="text-muted mt-2" style="font-size:0.8rem;">
                    Creado: <?= htmlspecialchars($detailPw['created_at'], ENT_QUOTES, 'UTF-8') ?>
                    | Modificado: <?= htmlspecialchars($detailPw['updated_at'], ENT_QUOTES, 'UTF-8') ?>
                </div>
            </div>
            <?php endif; // if $detailPw ?>
        
        <!-- Vista lista principal -->
        <?php else: ?>
        
        <div class="card">
            <div class="card-header">
                <h2 class="card-title">📋 Mis Contraseñas</h2>
                <div class="flex gap-1 flex-wrap">
                    <a href="index.php?create=1" class="btn btn-primary btn-sm">➕ Nueva</a>
                    <a href="index.php?export=1" class="btn btn-secondary btn-sm">📤 Exportar</a>
                    <a href="index.php?import=1" class="btn btn-secondary btn-sm">📥 Importar</a>
                    <a href="index.php?generate=1" class="btn btn-secondary btn-sm">🔑 Generar</a>
                </div>
            </div>
            
            <?php $passwords = Database::getAllPasswords(); ?>
            
            <?php if (empty($passwords)): ?>
            <div class="empty-state">
                <div class="empty-state-icon">🔐</div>
                <div class="empty-state-title">Sin contraseñas aún</div>
                <div class="empty-state-text">Agregue su primera contraseña para empezar.</div>
                <a href="index.php?create=1" class="btn btn-primary">➕ Agregar contraseña</a>
            </div>
            <?php else: ?>
            <div class="password-list">
                <?php foreach ($passwords as $pw): ?>
                <div class="password-item">
                    <div class="password-item-info">
                        <div class="password-item-name">
                            <a href="index.php?view=detail&id=<?= $pw['id'] ?>">
                                <?= htmlspecialchars($pw['name'], ENT_QUOTES, 'UTF-8') ?>
                            </a>
                        </div>
                        <?php if (!empty($pw['username'])): ?>
                        <div class="password-item-username">👤 <?= htmlspecialchars($pw['username'], ENT_QUOTES, 'UTF-8') ?></div>
                        <?php endif; ?>
                        <?php if (!empty($pw['url'])): ?>
                        <div class="password-item-url">🔗 <?= htmlspecialchars($pw['url'], ENT_QUOTES, 'UTF-8') ?></div>
                        <?php endif; ?>
                    </div>
                    <div class="password-item-actions">
                        <a href="index.php?view=detail&id=<?= $pw['id'] ?>" class="btn btn-sm btn-secondary">👁️</a>
                        <a href="index.php?edit=<?= $pw['id'] ?>" class="btn btn-sm btn-secondary">✏️</a>
                        <form method="post" action="index.php" style="display:inline;" 
                              onsubmit="return confirm('¿Eliminar esta contraseña?');">
                            <input type="hidden" name="action" value="delete">
                            <input type="hidden" name="id" value="<?= $pw['id'] ?>">
                            <input type="hidden" name="csrf_token" value="<?= Auth::getCsrfToken() ?>">
                            <button type="submit" class="btn btn-sm btn-danger">🗑️</button>
                        </form>
                    </div>
                </div>
                <?php endforeach; ?>
            </div>
            <?php endif; // if empty passwords ?>
        </div>
        
        <?php endif; // view=detail vs lista ?>
        
        <!-- ======== FORM: CREAR ======== -->
        <?php if (isset($_GET['create'])): ?>
        <div class="card">
            <div class="card-header">
                <h2 class="card-title">➕ Nueva Contraseña</h2>
                <a href="index.php" class="btn btn-secondary btn-sm">← Cancelar</a>
            </div>
            <form method="post" action="index.php">
                <input type="hidden" name="action" value="create">
                <input type="hidden" name="csrf_token" value="<?= Auth::getCsrfToken() ?>">
                <div class="form-group">
                    <label for="name">Nombre *</label>
                    <input type="text" id="name" name="name" class="form-control" placeholder="Ej: Gmail, GitHub" required>
                </div>
                <div class="form-row">
                    <div class="form-group">
                        <label for="url">URL</label>
                        <input type="url" id="url" name="url" class="form-control" placeholder="https://ejemplo.com">
                    </div>
                    <div class="form-group">
                        <label for="username">Usuario</label>
                        <input type="text" id="username" name="username" class="form-control" placeholder="usuario@ejemplo.com">
                    </div>
                </div>
                <div class="form-group">
                    <label for="password">Contraseña *</label>
                    <input type="text" id="password" name="password" class="form-control" placeholder="Contraseña" required
                           value="<?= isset($_SESSION['generated_password']) ? htmlspecialchars($_SESSION['generated_password'], ENT_QUOTES, 'UTF-8') : '' ?>">
                </div>
                <div class="form-group">
                    <label for="notes">Notas</label>
                    <textarea id="notes" name="notes" class="form-control" placeholder="Notas adicionales..."></textarea>
                </div>
                <button type="submit" class="btn btn-primary btn-block">💾 Guardar</button>
            </form>
        </div>
        <?php endif; ?>
        
        <!-- ======== FORM: EDITAR ======== -->
        <?php if (isset($_GET['edit'])):
            $editId = (int)$_GET['edit'];
            $editPw = Database::getPassword($editId);
        ?>
            <?php if ($editPw): 
                $editKey = Auth::getEncryptionKey();
                $editDecrypted = Crypto::decrypt($editPw['password'], $editKey);
            ?>
            <div class="card">
                <div class="card-header">
                    <h2 class="card-title">✏️ Editar: <?= htmlspecialchars($editPw['name'], ENT_QUOTES, 'UTF-8') ?></h2>
                    <a href="index.php" class="btn btn-secondary btn-sm">← Cancelar</a>
                </div>
                <form method="post" action="index.php">
                    <input type="hidden" name="action" value="update">
                    <input type="hidden" name="id" value="<?= $editId ?>">
                    <input type="hidden" name="csrf_token" value="<?= Auth::getCsrfToken() ?>">
                    <div class="form-group">
                        <label for="edit_name">Nombre *</label>
                        <input type="text" id="edit_name" name="name" class="form-control" 
                               value="<?= htmlspecialchars($editPw['name'], ENT_QUOTES, 'UTF-8') ?>" required>
                    </div>
                    <div class="form-row">
                        <div class="form-group">
                            <label for="edit_url">URL</label>
                            <input type="url" id="edit_url" name="url" class="form-control" 
                                   value="<?= htmlspecialchars($editPw['url'], ENT_QUOTES, 'UTF-8') ?>">
                        </div>
                        <div class="form-group">
                            <label for="edit_username">Usuario</label>
                            <input type="text" id="edit_username" name="username" class="form-control" 
                                   value="<?= htmlspecialchars($editPw['username'], ENT_QUOTES, 'UTF-8') ?>">
                        </div>
                    </div>
                    <div class="form-group">
                        <label for="edit_password">Contraseña <span class="text-muted">(vacío = mantener actual)</span></label>
                        <input type="text" id="edit_password" name="password" class="form-control" placeholder="Nueva contraseña (opcional)">
                    </div>
                    <div class="form-group">
                        <label for="edit_notes">Notas</label>
                        <textarea id="edit_notes" name="notes" class="form-control"><?= htmlspecialchars($editPw['notes'], ENT_QUOTES, 'UTF-8') ?></textarea>
                    </div>
                    <button type="submit" class="btn btn-primary btn-block">💾 Actualizar</button>
                </form>
            </div>
            <?php endif; // if $editPw ?>
        <?php endif; // edit ?>
        
        <!-- ======== EXPORTAR ======== -->
        <?php if (isset($_GET['export'])): ?>
        <div class="card">
            <div class="card-header">
                <h2 class="card-title">📤 Exportar Contraseñas</h2>
                <a href="index.php" class="btn btn-secondary btn-sm">← Cancelar</a>
            </div>
            <form method="post" action="index.php">
                <input type="hidden" name="action" value="export">
                <input type="hidden" name="csrf_token" value="<?= Auth::getCsrfToken() ?>">
                <p class="text-muted mb-2">
                    Se exportarán todas sus contraseñas en un archivo JSON.
                    Opcionalmente puede cifrar el archivo con una passphrase adicional.
                </p>
                <div class="form-group">
                    <label for="export_passphrase">Passphrase de exportación <span class="text-muted">(opcional)</span></label>
                    <input type="password" id="export_passphrase" name="export_passphrase" class="form-control" 
                           placeholder="Dejar vacío para exportar sin cifrado adicional">
                </div>
                <button type="submit" class="btn btn-primary">📥 Descargar exportación</button>
            </form>
        </div>
        <?php endif; ?>
        
        <!-- ======== IMPORTAR ======== -->
        <?php if (isset($_GET['import'])): ?>
        <div class="card">
            <div class="card-header">
                <h2 class="card-title">📥 Importar Contraseñas</h2>
                <a href="index.php" class="btn btn-secondary btn-sm">← Cancelar</a>
            </div>
            <form method="post" action="index.php" enctype="multipart/form-data">
                <input type="hidden" name="action" value="import">
                <input type="hidden" name="csrf_token" value="<?= Auth::getCsrfToken() ?>">
                <p class="text-muted mb-2">
                    Importe contraseñas desde un archivo JSON de exportación de PassKeep.
                    Las contraseñas se añadirán a las existentes.
                </p>
                <div class="form-group">
                    <label for="import_file">Archivo JSON</label>
                    <input type="file" id="import_file" name="import_file" class="form-control" accept=".json" required>
                </div>
                <div class="form-group">
                    <label for="import_passphrase">Passphrase de exportación <span class="text-muted">(si aplica)</span></label>
                    <input type="password" id="import_passphrase" name="import_passphrase" class="form-control" 
                           placeholder="Passphrase del archivo exportado">
                </div>
                <button type="submit" class="btn btn-primary">📥 Importar</button>
            </form>
        </div>
        <?php endif; ?>
        
        <!-- ======== GENERAR ======== -->
        <?php if (isset($_GET['generate'])): ?>
        <div class="card">
            <div class="card-header">
                <h2 class="card-title">🔑 Generar Contraseña Segura</h2>
                <a href="index.php" class="btn btn-secondary btn-sm">← Volver</a>
            </div>
            <form method="post" action="index.php">
                <input type="hidden" name="action" value="generate">
                <p class="text-muted mb-2">Genere una contraseña aleatoria segura para usar en una nueva entrada.</p>
                <button type="submit" class="btn btn-primary">🎲 Generar</button>
            </form>
            <?php if (isset($_SESSION['generated_password'])): ?>
            <div class="mt-2">
                <div class="detail-label">Contraseña generada</div>
                <div class="password-display mt-1"><?= htmlspecialchars($_SESSION['generated_password'], ENT_QUOTES, 'UTF-8') ?></div>
                <div class="mt-1"><a href="index.php?create=1" class="btn btn-sm btn-primary">➕ Usar en nueva entrada</a></div>
            </div>
            <?php endif; ?>
        </div>
        <?php endif; ?>
        
    </div>
</main>

<?php else: ?>

<!-- ======== LOGIN / SETUP ======== -->
<?php
try {
    Database::initialize();
    $isSetup = !Database::isInitialized();
} catch (Exception $e) {
    $isSetup = false;
    $error = 'Error de base de datos: ' . $e->getMessage();
}
?>

<main class="main">
    <div class="login-container">
        <div class="login-logo">
            <h1>🔐 PassKeep</h1>
            <p>Gestor de contraseñas auto-hosteado</p>
        </div>
        
        <?php if ($error): ?>
            <div class="alert alert-error"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>
        
        <div class="card">
            <?php if ($isSetup): ?>
            <h2 class="card-title mb-2">🆕 Configuración inicial</h2>
            <p class="text-muted mb-2">
                Establezca su passphrase maestra. Esta será la única clave para acceder a todas sus contraseñas.
                <strong>No hay recuperación posible. No la olvide.</strong>
            </p>
            <?php else: ?>
            <h2 class="card-title mb-2">🔑 Iniciar sesión</h2>
            <p class="text-muted mb-2">Ingrese su passphrase maestra para acceder a sus contraseñas.</p>
            <?php endif; ?>
            
            <form method="post" action="index.php">
                <input type="hidden" name="action" value="login">
                <div class="form-group">
                    <label for="passphrase">Passphrase maestra</label>
                    <input type="password" id="passphrase" name="passphrase" 
                           class="form-control passphrase-input" 
                           placeholder="••••••••••••" autofocus autocomplete="off" required>
                </div>
                <button type="submit" class="btn btn-primary btn-block">
                    <?= $isSetup ? '🔐 Configurar' : '🔓 Acceder' ?>
                </button>
            </form>
        </div>
        
        <p class="text-center text-muted mt-2" style="font-size:0.8rem;">
            PassKeep v<?= APP_VERSION ?> — Sin JavaScript, 100% server-rendered
        </p>
    </div>
</main>

<?php endif; // isAuthenticated ?>

</body>
</html>
