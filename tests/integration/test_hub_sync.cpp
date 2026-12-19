#include "hub_server.hpp"

#include "evbulut/crypto/openssl_crypto_provider.hpp"
#include "evbulut/protocol/wire_codec.hpp"
#include "evbulut/qt/qt_tcp_transport.hpp"
#include "evbulut/security/noise_session.hpp"

#include <QCoreApplication>
#include <QDateTime>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTcpSocket>
#include <QTemporaryDir>

#include <gtest/gtest.h>

#include <cstring>
#include <filesystem>
#include <functional>
#include <random>
#include <vector>

using namespace evbulut;
using namespace evbulut::hub;
using namespace evbulut::sync;

namespace {

void pumpUntil(const std::function<bool()>& pred, int timeoutMs = 8000) {
    QElapsedTimer t;
    t.start();
    while (!pred() && t.elapsed() < timeoutMs) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 2);
    }
}

std::vector<std::uint8_t> makeBytes(std::size_t n, std::uint32_t seed) {
    std::vector<std::uint8_t> out(n);
    std::mt19937 rng(seed);
    std::uniform_int_distribution<int> dist(0, 255);
    for (auto& b : out) b = static_cast<std::uint8_t>(dist(rng));
    return out;
}

class TestSyncClient {
public:
    explicit TestSyncClient(crypto::OpenSslCryptoProvider& crypto, SignKeyPair id)
        : crypto_(crypto), identity_(std::move(id)) {}

    bool connectAndHandshake(std::uint16_t port) {
        SignKeyPair copy{};
        copy.publicKey = identity_.publicKey;
        copy.privateKey = SecretBytes(identity_.privateKey.span(), crypto_.secureWipeFunction());
        noise_ = std::make_unique<NoiseSession>(HandshakeRole::Initiator, crypto_, std::move(copy));

        auto* sock = new QTcpSocket();
        transport_ = std::make_unique<qt::QTcpTransportAdapter>(
            sock,
            [this](std::span<const std::uint8_t> raw) { onFrame(raw); },
            [this]() { disconnected_ = true; });
        sock->connectToHost(QHostAddress::LocalHost, port);
        pumpUntil([&]() { return sock->state() == QAbstractSocket::ConnectedState || disconnected_; });
        if (sock->state() != QAbstractSocket::ConnectedState) return false;

        auto m1 = noise_->createInitiatorHello();
        if (!m1) return false;
        sendRaw(FrameType::HandshakeInit, m1.value());
        pumpUntil([&]() { return noise_->isEstablished() || disconnected_; });
        return noise_->isEstablished() && !disconnected_;
    }

    struct Reply {
        FrameType type{FrameType::ControlError};
        std::vector<std::uint8_t> payload{};
    };

    std::optional<Reply> requestSealed(FrameType type, std::span<const std::uint8_t> plain) {
        lastReply_.reset();
        SequenceNumber seq{0};
        auto sealed = noise_->seal(StreamId{0}, {}, plain, seq);
        if (!sealed) return std::nullopt;
        FrameHeader hdr{};
        hdr.type = type;
        hdr.flags = FrameFlags::kEncrypted;
        hdr.streamId = StreamId{0};
        hdr.sequence = seq;
        auto wire = encodeFrame(hdr, sealed.value());
        if (!wire || !transport_->sendFrame(StreamId{0}, wire.value())) return std::nullopt;
        pumpUntil([&]() { return lastReply_.has_value() || disconnected_; });
        return lastReply_;
    }

    void close() {
        if (transport_) transport_->close();
    }

    [[nodiscard]] bool isDisconnected() const noexcept { return disconnected_; }
    [[nodiscard]] DeviceId deviceId() const noexcept {
        return HubServer::deviceIdFromKey(identity_.publicKey);
    }

private:
    void sendRaw(FrameType type, std::span<const std::uint8_t> payload) {
        FrameHeader hdr{};
        hdr.type = type;
        auto wire = encodeFrame(hdr, payload);
        if (wire) (void)transport_->sendFrame(StreamId{0}, wire.value());
    }

    void onFrame(std::span<const std::uint8_t> raw) {
        auto dec = decodeFrame(raw);
        if (!dec) return;
        const auto& hdr = dec.value().header;
        const auto payload = dec.value().payload;
        if (hdr.type == FrameType::HandshakeResp) {
            auto m3 = noise_->handleResponderReplyAndFinish(payload);
            if (m3) sendRaw(FrameType::HandshakeFinish, m3.value());
            return;
        }
        if (hdr.type == FrameType::ControlError && (hdr.flags & FrameFlags::kEncrypted) == 0U) {
            disconnected_ = true;
            return;
        }
        if ((hdr.flags & FrameFlags::kEncrypted) != 0U) {
            auto opened = noise_->open(hdr.streamId, hdr.sequence, {}, payload);
            if (opened) lastReply_ = Reply{hdr.type, std::move(opened.value())};
        }
    }

    crypto::OpenSslCryptoProvider& crypto_;
    SignKeyPair identity_;
    std::unique_ptr<NoiseSession> noise_;
    std::unique_ptr<qt::QTcpTransportAdapter> transport_;
    std::optional<Reply> lastReply_{};
    bool disconnected_{false};
};

QByteArray serializeRevJson(const FileRevision& r) {
    QJsonArray chunks;
    for (const auto& c : r.chunks) {
        chunks.append(QJsonObject{
            {"offset", static_cast<qint64>(c.offset)},
            {"length", static_cast<int>(c.length)},
            {"digest", QString::fromStdString(CasChunkStore::digestToHex(c.digest))}
        });
    }
    const auto clk = r.clock.serialize();
    const QJsonObject obj{
        {"path", QString::fromStdString(r.normalizedPath)},
        {"totalBytes", static_cast<qint64>(r.totalBytes)},
        {"modifiedEpochMs", static_cast<qint64>(r.modifiedEpochMs)},
        {"isTombstone", r.isTombstone},
        {"merkleRoot", QString::fromStdString(CasChunkStore::digestToHex(r.merkleRoot))},
        {"clock", QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(clk.data()),
                                                 static_cast<qsizetype>(clk.size())).toHex())},
        {"chunks", chunks}
    };
    return QJsonDocument(obj).toJson(QJsonDocument::Compact);
}

} // namespace

TEST(HubSyncIntegrationTest, EndToEndPairDedupConflictTombstoneAndAllowlist) {
    int argc = 1;
    char arg0[] = "test_hub_sync";
    char* argv[] = {arg0};
    QCoreApplication app(argc, argv);

    QTemporaryDir tmp;
    ASSERT_TRUE(tmp.isValid());

    HubConfig cfg{};
    cfg.dataDirectory = std::filesystem::path(tmp.path().toUtf8().constData());
    cfg.port = 0;
    cfg.autoPurgeTrash = false; // Verify safe default!
    HubServer hub(cfg);
    ASSERT_TRUE(hub.start().hasValue());

    crypto::OpenSslCryptoProvider crypto;
    auto kpA = crypto.generateEd25519KeyPair();
    auto kpB = crypto.generateEd25519KeyPair();
    auto kpC = crypto.generateEd25519KeyPair();
    ASSERT_TRUE(kpA.hasValue());
    ASSERT_TRUE(kpB.hasValue());
    ASSERT_TRUE(kpC.hasValue());

    // Pair A and B during open pairing window
    hub.openPairingWindow(60U);
    TestSyncClient clientA(crypto, std::move(kpA.value()));
    TestSyncClient clientB(crypto, std::move(kpB.value()));
    ASSERT_TRUE(clientA.connectAndHandshake(hub.listeningPort()));
    ASSERT_TRUE(clientB.connectAndHandshake(hub.listeningPort()));
    EXPECT_TRUE(clientA.requestSealed(FrameType::SyncHello, {}).has_value());
    EXPECT_TRUE(clientB.requestSealed(FrameType::SyncHello, {}).has_value());
    hub.closePairingWindow();

    // S5: Unpaired device C MUST be rejected when pairing window is closed!
    bool rejected = false;
    QObject::connect(&hub, &HubServer::clientRejected, [&](const QString&) { rejected = true; });
    TestSyncClient clientC(crypto, std::move(kpC.value()));
    const bool cHandshaked = clientC.connectAndHandshake(hub.listeningPort());
    pumpUntil([&]() { return clientC.isDisconnected(); }, 2000);
    EXPECT_TRUE(rejected);
    EXPECT_TRUE(!cHandshaked || clientC.isDisconnected());
    EXPECT_FALSE(clientC.requestSealed(FrameType::SyncHello, {}).has_value());

    // S1: A puts a chunk and commits entry
    const auto chunkData = makeBytes(32U * 1024U, 1001U);
    const HashDigest digA = crypto.hash(chunkData);
    std::vector<std::uint8_t> putPayload;
    putPayload.insert(putPayload.end(), digA.begin(), digA.end());
    putPayload.insert(putPayload.end(), chunkData.begin(), chunkData.end());
    auto putResp = clientA.requestSealed(FrameType::SyncPutChunk, putPayload);
    ASSERT_TRUE(putResp.has_value());
    EXPECT_EQ(putResp->type, FrameType::ChunkAck);
    EXPECT_EQ(putResp->payload.front(), 0U);

    // S2: HasChunks proves chunk already present (zero redundant upload)
    std::vector<std::uint8_t> hasReq(4U + digA.size(), 0U);
    wire_le::writeU32(hasReq.data(), 1U);
    std::memcpy(hasReq.data() + 4U, digA.data(), digA.size());
    auto hasResp = clientB.requestSealed(FrameType::SyncHasChunks, hasReq);
    ASSERT_TRUE(hasResp.has_value());
    EXPECT_EQ(hasResp->type, FrameType::SyncMissingChunks);
    EXPECT_EQ(hasResp->payload[4], 0U); // bit 0 == 0 => NOT missing!

    // B fetches the exact chunk back and verifies BLAKE3 identity
    auto getResp = clientB.requestSealed(FrameType::SyncGetChunk, digA);
    ASSERT_TRUE(getResp.has_value());
    ASSERT_EQ(getResp->payload.size(), digA.size() + chunkData.size());
    EXPECT_TRUE(std::equal(chunkData.begin(), chunkData.end(), getResp->payload.begin() + digA.size()));

    // Commit v1 from A
    VectorClock vcA;
    ASSERT_TRUE(vcA.increment(clientA.deviceId()).hasValue());
    FileRevision revA{};
    revA.normalizedPath = "ortak/notlar_şğü.md";
    revA.totalBytes = chunkData.size();
    revA.modifiedEpochMs = QDateTime::currentMSecsSinceEpoch();
    revA.clock = vcA;
    revA.merkleRoot = digA;
    revA.chunks.push_back({0ULL, static_cast<std::uint32_t>(chunkData.size()), digA});
    const QByteArray revAJson = serializeRevJson(revA);
    auto cA = clientA.requestSealed(
        FrameType::SyncCommitEntry,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(revAJson.constData()),
                                      static_cast<std::size_t>(revAJson.size())));
    ASSERT_TRUE(cA.has_value());
    const auto cAObj = QJsonDocument::fromJson(
        QByteArray(reinterpret_cast<const char*>(cA->payload.data()),
                   static_cast<qsizetype>(cA->payload.size()))).object();
    EXPECT_EQ(cAObj.value("outcome").toInt(), static_cast<int>(CommitOutcome::Applied));

    // S3: Concurrent edit from B -> ConflictPreserved (ZERO data loss!)
    VectorClock vcB;
    ASSERT_TRUE(vcB.increment(clientB.deviceId()).hasValue());
    FileRevision revB = revA;
    revB.modifiedEpochMs = revA.modifiedEpochMs + 1000LL;
    revB.clock = vcB;
    const QByteArray revBJson = serializeRevJson(revB);
    auto cB = clientB.requestSealed(
        FrameType::SyncCommitEntry,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(revBJson.constData()),
                                      static_cast<std::size_t>(revBJson.size())));
    ASSERT_TRUE(cB.has_value());
    const auto cBObj = QJsonDocument::fromJson(
        QByteArray(reinterpret_cast<const char*>(cB->payload.data()),
                   static_cast<qsizetype>(cB->payload.size()))).object();
    EXPECT_EQ(cBObj.value("outcome").toInt(), static_cast<int>(CommitOutcome::ConflictPreserved));
    EXPECT_TRUE(cBObj.contains("conflictCopy"));

    // S4: A deletes (Tombstone) -> GC with autoPurgeTrash=false keeps chunk -> restore brings it back!
    VectorClock vcDel = hub.catalog().getCurrent("ortak/notlar_şğü.md")->clock;
    ASSERT_TRUE(vcDel.increment(clientA.deviceId()).hasValue());
    ASSERT_TRUE(hub.catalog().markTombstone("ortak/notlar_şğü.md", clientA.deviceId(), vcDel,
                                            QDateTime::currentMSecsSinceEpoch()).hasValue());
    auto gcRes = hub.runGarbageCollect(false);
    ASSERT_TRUE(gcRes.hasValue());
    EXPECT_TRUE(hub.cas().hasChunk(digA));

    auto restored = hub.restorePath("ortak/notlar_şğü.md");
    ASSERT_TRUE(restored.hasValue());
    EXPECT_FALSE(restored.value().isTombstone);

    clientA.close();
    clientB.close();
    clientC.close();
    hub.stop();
}
