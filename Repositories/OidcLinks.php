<?php

/**
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc\Repositories;

use Leantime\Core\Db\Db as DbCore;
use PDO;

/**
 * Data access for zp_oidc_links (one OIDC subject -> one Leantime user).
 *
 * `subject` (the IdP's immutable `sub` claim) is the matching key and is
 * globally unique. `email_at_link` records the email only at the moment the
 * link is established (audit / re-matching reference) and is never used as a
 * matching key — once linked, `subject` is authoritative, so the link survives
 * email changes at the IdP. There is no FK to zp_user (Leantime core tables do
 * not constrain to zp_user with FKs; integrity is handled in the application,
 * and a cross-version-fragile FK breaks CREATE TABLE on some MariaDB/MySQL
 * setups). Orphaned rows for deleted users are harmless and can be reaped later
 * via a user-deletion event listener.
 */
class OidcLinks
{
    /** Run the idempotent CREATE TABLE at most once per request. */
    private static bool $schemaEnsured = false;

    public function __construct(private DbCore $db) {}

    /**
     * Create the table if it doesn't exist. Called from
     * Services\AdvancedOidc::install() (plugin-manager install) AND lazily
     * before each query so the plugin also works when enabled via the
     * LEANTIME_PLUGINS config (where install() never runs).
     */
    public function ensureSchema(): void
    {
        if (self::$schemaEnsured) {
            return;
        }

        $sql = 'CREATE TABLE IF NOT EXISTS zp_oidc_links (
            id              INT(11) NOT NULL AUTO_INCREMENT,
            subject         VARCHAR(255) NOT NULL,
            leantime_user_id INT(11) NOT NULL,
            email_at_link   VARCHAR(255) DEFAULT NULL,
            created_at      DATETIME NOT NULL,
            updated_at      DATETIME DEFAULT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uq_subject (subject),
            KEY idx_user (leantime_user_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';

        $this->db->database->exec($sql);
        self::$schemaEnsured = true;
    }

    public function dropSchema(): void
    {
        $this->db->database->exec('DROP TABLE IF EXISTS zp_oidc_links');
        self::$schemaEnsured = false;
    }

    /** Reverse lookup: subject -> Leantime userId (null if not linked). */
    public function getUserIdBySubject(string $subject): ?int
    {
        $this->ensureSchema();

        $sql = 'SELECT leantime_user_id FROM zp_oidc_links WHERE subject = :subject LIMIT 1';
        $stmn = $this->db->database->prepare($sql);
        $stmn->bindValue(':subject', $subject, PDO::PARAM_STR);
        $stmn->execute();
        $row = $stmn->fetch(PDO::FETCH_ASSOC);
        $stmn->closeCursor();

        return $row ? (int) $row['leantime_user_id'] : null;
    }

    /** The full link row for a subject, or null if none. */
    public function getLinkBySubject(string $subject): ?array
    {
        $this->ensureSchema();

        $sql = 'SELECT * FROM zp_oidc_links WHERE subject = :subject LIMIT 1';
        $stmn = $this->db->database->prepare($sql);
        $stmn->bindValue(':subject', $subject, PDO::PARAM_STR);
        $stmn->execute();
        $row = $stmn->fetch(PDO::FETCH_ASSOC);
        $stmn->closeCursor();

        return $row ?: null;
    }

    /**
     * Establish a link subject -> userId. `emailAtLink` is stored for audit
     * only. createdAt is set here (UTC). Returns false if the subject already
     * exists (UNIQUE) or the insert fails.
     */
    public function addLink(string $subject, int $userId, ?string $emailAtLink): bool
    {
        $this->ensureSchema();

        $sql = 'INSERT INTO zp_oidc_links
                    (subject, leantime_user_id, email_at_link, created_at)
                VALUES
                    (:subject, :userId, :emailAtLink, :createdAt)';
        $stmn = $this->db->database->prepare($sql);
        $stmn->bindValue(':subject', $subject, PDO::PARAM_STR);
        $stmn->bindValue(':userId', $userId, PDO::PARAM_INT);
        $stmn->bindValue(':emailAtLink', $emailAtLink, $emailAtLink === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
        $stmn->bindValue(':createdAt', gmdate('Y-m-d H:i:s'), PDO::PARAM_STR);
        $result = $stmn->execute();
        $stmn->closeCursor();

        return $result;
    }
}
