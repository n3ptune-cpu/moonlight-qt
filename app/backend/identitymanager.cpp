#include "identitymanager.h"
#include "path.h"
#include "utils.h"

#include <QDebug>
#include <QDir>
#include <QStandardPaths>

#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/rand.h>

#define SER_UNIQUEID "uniqueid"
#define SER_CERT "certificate"
#define SER_KEY "key"
#define SER_MULTIINSTANCE "multiinstance"

// Each additional instance claims a slot and gets its own identity
#define MAX_INSTANCE_SLOTS 8

IdentityManager* IdentityManager::s_Im = nullptr;
QString IdentityManager::s_InstanceName;
QList<QLockFile*> IdentityManager::s_SlotLocks;

void IdentityManager::setInstanceName(const QString& name)
{
    Q_ASSERT(s_Im == nullptr);
    s_InstanceName = name;
}

QString IdentityManager::settingsKey(const char* baseKey)
{
    if (m_InstanceQualifier.isEmpty()) {
        return QString(baseKey);
    }

    return QString(baseKey) + "-" + m_InstanceQualifier;
}

void IdentityManager::claimInstanceSlot()
{
    m_InstanceQualifier = s_InstanceName;

    if (m_InstanceQualifier.isEmpty()) {
        // Only claim a slot if multiple instances are allowed. The first
        // instance always claims slot 0, which keeps the legacy (unsuffixed)
        // identity keys, so the default behavior is unchanged.
        QSettings settings;
        if (!settings.value(SER_MULTIINSTANCE, false).toBool()) {
            return;
        }

        for (int slot = 0; slot < MAX_INSTANCE_SLOTS; slot++) {
            QLockFile* lock = new QLockFile(Path::getCacheDir() + QString("/instance-slot-%1.lock").arg(slot));
            if (lock->tryLock(0)) {
                // Keep the lock alive for the lifetime of the process
                s_SlotLocks.append(lock);

                if (slot > 0) {
                    m_InstanceQualifier = QString("slot%1").arg(slot);
                    qInfo() << "Claimed instance slot" << slot;
                }
                break;
            }

            delete lock;
        }

        if (m_InstanceQualifier.isEmpty()) {
            qInfo() << "No free instance slots available; sharing the default identity";
            return;
        }
    }

    // Scope this process's entire settings store into a per-instance
    // directory: preferences, identity, pairings and host list all become
    // separate, so concurrent instances never clobber each other's state
    // (resolution changes, quit prompts for other sessions, etc.).
    QString baseDir;
    if (QFile::exists(QDir::currentPath() + "/portable.dat")) {
        baseDir = QDir::currentPath() + "/Instances";
    }
    else {
        baseDir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/Instances";
    }

    QDir().mkpath(baseDir);
    QString scopedDir = baseDir + "/" + m_InstanceQualifier;
    QDir().mkpath(scopedDir);

    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, scopedDir);
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, scopedDir);

    qInfo() << "Using instance settings directory" << scopedDir;
}

IdentityManager*
IdentityManager::get()
{
    // This will always be called first on the main thread,
    // so it's safe to initialize without locks.
    if (s_Im == nullptr) {
        s_Im = new IdentityManager();
    }

    return s_Im;
}

void IdentityManager::createCredentials(QSettings& settings)
{
    X509* cert = X509_new();
    THROW_BAD_ALLOC_IF_NULL(cert);

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_PKEY* pk = EVP_RSA_gen(2048);
    THROW_BAD_ALLOC_IF_NULL(pk);
#else
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    THROW_BAD_ALLOC_IF_NULL(ctx);

    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);

    // pk must be initialized on input
    EVP_PKEY* pk = NULL;
    EVP_PKEY_keygen(ctx, &pk);

    EVP_PKEY_CTX_free(ctx);
    THROW_BAD_ALLOC_IF_NULL(pk);
#endif

    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 0);
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 60 * 60 * 24 * 365 * 20); // 20 yrs
#else
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 60 * 60 * 24 * 365 * 20); // 20 yrs
#endif

    X509_set_pubkey(cert, pk);

    X509_NAME* name = X509_NAME_new();
    THROW_BAD_ALLOC_IF_NULL(name);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<unsigned char *>(const_cast<char*>("NVIDIA GameStream Client")),
                               -1, -1, 0);
    X509_set_subject_name(cert, name);
    X509_set_issuer_name(cert, name);
    X509_NAME_free(name);

    X509_sign(cert, pk, EVP_sha256());

    BIO* biokey = BIO_new(BIO_s_mem());
    THROW_BAD_ALLOC_IF_NULL(biokey);
    PEM_write_bio_PrivateKey(biokey, pk, NULL, NULL, 0, NULL, NULL);

    BIO* biocert = BIO_new(BIO_s_mem());
    THROW_BAD_ALLOC_IF_NULL(biocert);
    PEM_write_bio_X509(biocert, cert);

    BUF_MEM* mem;
    BIO_get_mem_ptr(biokey, &mem);
    m_CachedPrivateKey = QByteArray(mem->data, (int)mem->length);
    m_CachedSslKey = QSslKey();

    BIO_get_mem_ptr(biocert, &mem);
    m_CachedPemCert = QByteArray(mem->data, (int)mem->length);
    m_CachedSslCert = QSslCertificate();

    X509_free(cert);
    EVP_PKEY_free(pk);
    BIO_free(biokey);
    BIO_free(biocert);

    // Check that the new keypair is valid before persisting it
    if (getSslCertificate().isNull()) {
        qFatal("Newly generated certificate is unreadable");
    }
    if (getSslKey().isNull()) {
        qFatal("Newly generated private key is unreadable");
    }

    settings.setValue(settingsKey(SER_CERT), m_CachedPemCert);
    settings.setValue(settingsKey(SER_KEY), m_CachedPrivateKey);

    qInfo() << "Wrote new identity credentials to settings";
}

IdentityManager::IdentityManager()
{
    claimInstanceSlot();

    QSettings settings;

    m_CachedPemCert = settings.value(settingsKey(SER_CERT)).toByteArray();
    m_CachedPrivateKey = settings.value(settingsKey(SER_KEY)).toByteArray();

    if (m_CachedPemCert.isEmpty() || m_CachedPrivateKey.isEmpty()) {
        qInfo() << "No existing credentials found";
        createCredentials(settings);
    }
    else if (getSslCertificate().isNull()) {
        qWarning() << "Certificate is unreadable";
        createCredentials(settings);
    }
    else if (getSslKey().isNull()) {
        qWarning() << "Private key is unreadable";
        createCredentials(settings);
    }

    // We should have valid credentials now. If not, we're screwed
    if (getSslCertificate().isNull()) {
        qFatal("Certificate is unreadable");
    }
    if (getSslKey().isNull()) {
        qFatal("Private key is unreadable");
    }

    // Load the unique ID from settings
    m_CachedUniqueId = settings.value(settingsKey(SER_UNIQUEID)).toString();
    if (!m_CachedUniqueId.isEmpty()) {
        qInfo() << "Loaded unique ID from settings:" << m_CachedUniqueId;
    }
    else {
        // Generate a new unique ID in base 16
        uint64_t uid;
        RAND_bytes(reinterpret_cast<unsigned char*>(&uid), sizeof(uid));
        m_CachedUniqueId = QString::number(uid, 16);

        qInfo() << "Generated new unique ID:" << m_CachedUniqueId;

        settings.setValue(settingsKey(SER_UNIQUEID), m_CachedUniqueId);
    }
}

QSslCertificate
IdentityManager::getSslCertificate()
{
    if (m_CachedSslCert.isNull()) {
        m_CachedSslCert = QSslCertificate(m_CachedPemCert);
    }
    return m_CachedSslCert;
}

QSslKey
IdentityManager::getSslKey()
{
    if (m_CachedSslKey.isNull()) {
#if (OPENSSL_VERSION_NUMBER < 0x10100000L)
        BIO* bio = BIO_new_mem_buf(const_cast<char*>(m_CachedPrivateKey.constData()), -1);
#else
        BIO* bio = BIO_new_mem_buf(m_CachedPrivateKey.constData(), -1);
#endif
        THROW_BAD_ALLOC_IF_NULL(bio);

        EVP_PKEY* pk = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        if (pk == nullptr) {
            return m_CachedSslKey;
        }

        bio = BIO_new(BIO_s_mem());
        THROW_BAD_ALLOC_IF_NULL(bio);

        // We must write out our PEM in the old PKCS1 format for SecureTransport
        // on macOS/iOS to be able to read it.
#ifdef Q_OS_DARWIN
        PEM_write_bio_PrivateKey_traditional(bio, pk, nullptr, nullptr, 0, nullptr, 0);
#else
        PEM_write_bio_PrivateKey(bio, pk, nullptr, nullptr, 0, nullptr, 0);
#endif

        BUF_MEM* mem;
        BIO_get_mem_ptr(bio, &mem);
        m_CachedSslKey = QSslKey(QByteArray(mem->data, (int)mem->length), getSslCertificate().publicKey().algorithm());

        BIO_free(bio);
        EVP_PKEY_free(pk);
    }
    return m_CachedSslKey;
}

QSslConfiguration
IdentityManager::getSslConfig()
{
    QSslConfiguration sslConfig(QSslConfiguration::defaultConfiguration());
    sslConfig.setLocalCertificate(getSslCertificate());
    sslConfig.setPrivateKey(getSslKey());
    return sslConfig;
}

QString
IdentityManager::getProfileName()
{
    return m_InstanceQualifier.isEmpty() ? QStringLiteral("default") : m_InstanceQualifier;
}

QString
IdentityManager::getUniqueId()
{
    return m_CachedUniqueId;
}

QByteArray
IdentityManager::getCertificate()
{
    return m_CachedPemCert;
}

QByteArray
IdentityManager::getPrivateKey()
{
    return m_CachedPrivateKey;
}
