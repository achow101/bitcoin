// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit.

#ifndef BITCOIN_WALLET_LEGACY_MIGRATION_H
#define BITCOIN_WALLET_LEGACY_MIGRATION_H

#include <wallet/wallet.h>

#include <wallet/legacy/bdbro.h>
#include <wallet/legacy/spkm.h>

namespace wallet {
namespace legacy_migration {

class LegacyWallet : public CWallet
{
private:
    std::unique_ptr<BerkeleyRODatabase> m_bdbro_database;
public:
    LegacyWallet(const std::string& name, std::unique_ptr<BerkeleyRODatabase> database)
        : CWallet::CWallet(/*chain=*/nullptr, name, nullptr),
        m_bdbro_database(std::move(database))
    {}

    WalletDatabase& GetDatabase() const override;
    BerkeleyRODatabase& GetBDBRODatabase() const;

    //! Get the LegacyDataSPKM used for all legacy output types and both internal and external chains.
    LegacyDataSPKM* GetLegacyDataSPKM() const;
    LegacyDataSPKM* GetOrCreateLegacyDataSPKM();

    //! Create a LegacyDataSPKM and set it for all legacy output types and both internal and external chains.
    void SetupLegacyDataSPKM();

    //! Get all of the descriptors from a legacy wallet
    std::optional<MigrationData> GetDescriptorsForLegacy(bilingual_str& error) const EXCLUSIVE_LOCKS_REQUIRED(cs_wallet);

    //! Adds the ScriptPubKeyMans from MigrationData to this wallet, removes the LegacyDataSPKM,
    //! and moves transaction and address book entries to watchonly_wallet or solvable_wallet as needed.
    util::Result<void> ApplyMigrationData(MigrationData& data) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet);

    DBErrors ReorderTransactions();
};

struct MigrationResult {
    std::string wallet_name;
    std::optional<std::string> watchonly_wallet_name;
    std::optional<std::string> solvables_wallet_name;
    std::shared_ptr<CWallet> wallet;
    std::shared_ptr<CWallet> watchonly_wallet;
    std::shared_ptr<CWallet> solvables_wallet;
    fs::path backup_path;
};

//! Do all steps to migrate a legacy wallet to a descriptor wallet
[[nodiscard]] util::Result<MigrationResult> MigrateLegacyToDescriptor(const std::string& wallet_name, const SecureString& passphrase, WalletContext& context, bool load_wallet = true);

} // namespace legacy_migration
} // namespace wallet

#endif // BITCOIN_WALLET_LEGACY_MIGRATION_H
