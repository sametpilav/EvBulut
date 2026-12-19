#include "evbulut/qt/qt_udp_discovery.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/protocol/wire_codec.hpp"

#include <QDateTime>
#include <QHostAddress>
#include <QNetworkInterface>

#include <array>
#include <cstring>

namespace evbulut::qt {
namespace {

constexpr std::array<std::uint8_t, 4> kBeaconMagic = {'E', 'B', 'D', '1'};
constexpr std::size_t kBeaconMaxBytes = 512U;

std::string hexEncodePrefix(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (const std::uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

} // namespace

QUdpDiscoveryAdapter::QUdpDiscoveryAdapter(ICryptoProvider& crypto,
                                           const SignKeyPair& identityKeys,
                                           std::uint16_t discoveryPort,
                                           QObject* parent)
    : QObject(parent),
      crypto_(crypto),
      identityKeys_(identityKeys),
      port_(discoveryPort) {
    connect(&socket_, &QUdpSocket::readyRead, this, &QUdpDiscoveryAdapter::onReadyRead);
    connect(&beaconTimer_, &QChronoTimer::timeout, this, &QUdpDiscoveryAdapter::broadcastBeacon);
    connect(&pruneTimer_, &QChronoTimer::timeout, this, &QUdpDiscoveryAdapter::pruneExpiredPeers);
}

QUdpDiscoveryAdapter::~QUdpDiscoveryAdapter() {
    stop();
}

Result<void> QUdpDiscoveryAdapter::start(const PeerInfo& localPeer,
                                         PeerCallback onDiscovered,
                                         PeerLostCallback onLost) {
    localPeer_ = localPeer;
    onDiscovered_ = std::move(onDiscovered);
    onLost_ = std::move(onLost);

    if (!socket_.bind(QHostAddress::AnyIPv4, port_,
                      QUdpSocket::ShareAddress | QUdpSocket::ReuseAddressHint)) {
        return Error::make(ErrorCategory::Transport, ErrorCode::ConnectionFailed,
                           socket_.errorString().toStdString());
    }

    const QHostAddress group(QString::fromLatin1(
        ProtocolConstants::kDefaultMulticastGroupV4.data(),
        static_cast<qsizetype>(ProtocolConstants::kDefaultMulticastGroupV4.size())));

    // Join multicast group on every multicast-capable non-loopback interface
    for (const auto& iface : QNetworkInterface::allInterfaces()) {
        if ((iface.flags() & QNetworkInterface::IsUp) &&
            (iface.flags() & QNetworkInterface::IsRunning) &&
            (iface.flags() & QNetworkInterface::CanMulticast) &&
            !(iface.flags() & QNetworkInterface::IsLoopBack)) {
            socket_.joinMulticastGroup(group, iface);
        }
    }

    beaconTimer_.setInterval(SecurityLimits::kDiscoveryInterval);
    pruneTimer_.setInterval(SecurityLimits::kDiscoveryInterval);
    beaconTimer_.start();
    pruneTimer_.start();
    broadcastBeacon();
    return Result<void>::ok();
}

void QUdpDiscoveryAdapter::stop() {
    beaconTimer_.stop();
    pruneTimer_.stop();
    if (socket_.state() != QAbstractSocket::UnconnectedState) {
        socket_.close();
    }
    knownPeers_.clear();
}

void QUdpDiscoveryAdapter::broadcastBeacon() {
    std::array<std::uint8_t, CryptoConstants::kBeaconNonceBytes> nonce{};
    if (!crypto_.fillRandom(nonce)) {
        return;
    }

    const std::string name = localPeer_.displayName.substr(0, SecurityLimits::kMaxDisplayNameBytes);
    const std::string plat = localPeer_.platform.substr(0, 16);

    // Payload: magic(4) + port(2) + nonce(16) + nameLen(1) + name + platLen(1) + plat + pubKey(32)
    std::vector<std::uint8_t> body;
    body.reserve(4 + 2 + nonce.size() + 1 + name.size() + 1 + plat.size() +
                 CryptoConstants::kSignPublicKeyBytes + CryptoConstants::kSignatureBytes);

    body.insert(body.end(), kBeaconMagic.begin(), kBeaconMagic.end());
    std::array<std::uint8_t, 2> portBytes{};
    wire_le::writeU16(portBytes.data(), localPeer_.transferPort);
    body.insert(body.end(), portBytes.begin(), portBytes.end());
    body.insert(body.end(), nonce.begin(), nonce.end());
    body.push_back(static_cast<std::uint8_t>(name.size()));
    body.insert(body.end(), name.begin(), name.end());
    body.push_back(static_cast<std::uint8_t>(plat.size()));
    body.insert(body.end(), plat.begin(), plat.end());
    body.insert(body.end(), identityKeys_.publicKey.begin(), identityKeys_.publicKey.end());

    auto sigRes = crypto_.signEd25519(identityKeys_.privateKey, body);
    if (!sigRes) {
        return;
    }
    body.insert(body.end(), sigRes.value().begin(), sigRes.value().end());

    const QHostAddress group(QString::fromLatin1(
        ProtocolConstants::kDefaultMulticastGroupV4.data(),
        static_cast<qsizetype>(ProtocolConstants::kDefaultMulticastGroupV4.size())));
    socket_.writeDatagram(
        reinterpret_cast<const char*>(body.data()),
        static_cast<qint64>(body.size()),
        group,
        port_);
}

void QUdpDiscoveryAdapter::onReadyRead() {
    while (socket_.hasPendingDatagrams()) {
        const qint64 pendingSize = socket_.pendingDatagramSize();
        if (pendingSize <= 0 || static_cast<std::size_t>(pendingSize) > kBeaconMaxBytes) {
            socket_.readDatagram(nullptr, 0);
            continue;
        }

        // Qt 6.8 resizeForOverwrite avoids redundant zero-initialization on every datagram
        QByteArray datagram;
        datagram.resizeForOverwrite(pendingSize);
        QHostAddress sender;
        quint16 senderPort = 0;
        const qint64 n = socket_.readDatagram(datagram.data(), datagram.size(), &sender, &senderPort);
        if (n <= static_cast<qint64>(kBeaconMagic.size() + 2 + CryptoConstants::kBeaconNonceBytes + 2 +
                                      CryptoConstants::kSignPublicKeyBytes + CryptoConstants::kSignatureBytes)) {
            continue;
        }

        const std::span<const std::uint8_t> raw(
            reinterpret_cast<const std::uint8_t*>(datagram.constData()),
            static_cast<std::size_t>(n));
        if (!std::equal(kBeaconMagic.begin(), kBeaconMagic.end(), raw.begin())) {
            continue;
        }

        const std::size_t signedLen = raw.size() - CryptoConstants::kSignatureBytes;
        const auto signedPart = raw.first(signedLen);
        Signature sig{};
        std::memcpy(sig.data(), raw.data() + signedLen, sig.size());

        std::size_t off = kBeaconMagic.size();
        const std::uint16_t transferPort = wire_le::readU16(signedPart.data() + off);
        off += 2;
        off += CryptoConstants::kBeaconNonceBytes;
        if (off >= signedPart.size()) {
            continue;
        }
        const std::size_t nameLen = signedPart[off++];
        if (nameLen > SecurityLimits::kMaxDisplayNameBytes || off + nameLen >= signedPart.size()) {
            continue;
        }
        std::string name(reinterpret_cast<const char*>(signedPart.data() + off), nameLen);
        off += nameLen;

        const std::size_t platLen = signedPart[off++];
        if (off + platLen + CryptoConstants::kSignPublicKeyBytes != signedPart.size()) {
            continue;
        }
        std::string plat(reinterpret_cast<const char*>(signedPart.data() + off), platLen);
        off += platLen;

        SignPublicKey pubKey{};
        std::memcpy(pubKey.data(), signedPart.data() + off, pubKey.size());

        // Ignore own beacons
        if (crypto_.constantTimeEquals(pubKey, identityKeys_.publicKey)) {
            continue;
        }
        // Drop forged/tampered beacons
        if (!crypto_.verifyEd25519(pubKey, signedPart, sig)) {
            continue;
        }

        PeerInfo info{};
        info.peerId = hexEncodePrefix(std::span<const std::uint8_t>(pubKey.data(), 8));
        info.displayName = std::move(name);
        info.platform = std::move(plat);
        info.address = sender.toString().toStdString();
        info.transferPort = transferPort;
        info.identityKey = pubKey;
        info.lastSeenEpochMs = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch());

        const bool isNew = (knownPeers_.find(info.peerId) == knownPeers_.end());
        knownPeers_[info.peerId] = info;
        if (isNew && onDiscovered_) {
            onDiscovered_(info);
        }
    }
}

void QUdpDiscoveryAdapter::pruneExpiredPeers() {
    const std::uint64_t nowMs = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch());
    const std::uint64_t ttlMs = static_cast<std::uint64_t>(SecurityLimits::kDiscoveryTtl.count()) * 1000ULL;

    for (auto it = knownPeers_.begin(); it != knownPeers_.end();) {
        if (nowMs > it->second.lastSeenEpochMs && (nowMs - it->second.lastSeenEpochMs) > ttlMs) {
            const std::string id = it->first;
            it = knownPeers_.erase(it);
            if (onLost_) {
                onLost_(id);
            }
        } else {
            ++it;
        }
    }
}

} // namespace evbulut::qt
