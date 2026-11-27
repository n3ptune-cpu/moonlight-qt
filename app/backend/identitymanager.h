#pragma once

#include <QLockFile>
#include <QList>
#include <QSslConfiguration>
#include <QSslCertificate>
#include <QSslKey>
#include <QSettings>

class IdentityManager
{
public:
    // Sets an explicit identity qualifier for this process (from the
    // "-instance <name>" command line option). Must be called before get().
    // When unset and the "allow multiple instances" preference is enabled,
    // an instance slot is claimed automatically in the constructor.
    static
    void setInstanceName(const QString& name);

    QString
    getUniqueId();

    // "default" when this process shares the main settings store
    QString
    getProfileName();

    QByteArray
    getCertificate();

    QByteArray
    getPrivateKey();

    QSslConfiguration
    getSslConfig();

    static
    IdentityManager*
    get();

private:
    IdentityManager();

    QSslCertificate
    getSslCertificate();

    QSslKey
    getSslKey();

    void
    createCredentials(QSettings& settings);

    void
    claimInstanceSlot();

    QString
    settingsKey(const char* baseKey);

    // Initialized in constructor
    QByteArray m_CachedPrivateKey;
    QByteArray m_CachedPemCert;
    QString m_InstanceQualifier;

    // Lazy initialized
    QString m_CachedUniqueId;
    QSslCertificate m_CachedSslCert;
    QSslKey m_CachedSslKey;

    static IdentityManager* s_Im;
    static QString s_InstanceName;
    static QList<QLockFile*> s_SlotLocks;
};
