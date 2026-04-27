from dataclasses import dataclass
from typing import List, Optional, Dict
from uuid import UUID

from db import get_session
from models import CredentialModel, ScanCredentialModel
from crypto import decrypt_secret, CryptoError
from logger import logger
from scope_matcher import filter_credentials_for_target


@dataclass
class ResolvedCredential:
    type: str
    username: Optional[str]
    secret: str
    scope: str

    def __repr__(self) -> str:
        return f"ResolvedCredential(type={self.type}, username={self.username}, scope={self.scope}, secret=***)"


class CredentialResolutionError(Exception):
    pass


class CredentialResolver:
    def resolve_for_scan(self, scan_id: str) -> List[ResolvedCredential]:
        try:
            scan_uuid = UUID(scan_id)
        except ValueError as e:
            raise CredentialResolutionError(f"Invalid scan_id format: {scan_id}")

        try:
            with get_session() as session:
                scan_creds = (
                    session.query(ScanCredentialModel)
                    .filter(ScanCredentialModel.scan_id == scan_uuid)
                    .all()
                )

                if not scan_creds:
                    return []

                credential_ids = [sc.credential_id for sc in scan_creds]

                credentials = (
                    session.query(CredentialModel)
                    .filter(CredentialModel.credential_id.in_(credential_ids))
                    .all()
                )

                resolved = []
                for cred in credentials:
                    try:
                        decrypted_secret = decrypt_secret(cred.secret_encrypted)
                        resolved.append(
                            ResolvedCredential(
                                type=cred.type,
                                username=cred.username,
                                secret=decrypted_secret,
                                scope=cred.scope,
                            )
                        )
                        logger.debug(
                            "Credential resolved",
                            credential_id=str(cred.credential_id),
                            type=cred.type,
                            scope=cred.scope,
                        )
                    except CryptoError as e:
                        raise CredentialResolutionError(
                            f"Failed to decrypt credential {cred.credential_id}: {e}"
                        )

                logger.info(
                    "Credentials resolved for scan",
                    scan_id=scan_id,
                    credential_count=len(resolved),
                )
                return resolved

        except CredentialResolutionError:
            raise
        except Exception as e:
            raise CredentialResolutionError(f"Database error resolving credentials: {e}")

    def resolve_by_ids(self, credential_ids: List[str]) -> List[ResolvedCredential]:
        if not credential_ids:
            return []

        try:
            uuids = [UUID(cid) for cid in credential_ids]
        except ValueError as e:
            raise CredentialResolutionError(f"Invalid credential_id format: {e}")

        try:
            with get_session() as session:
                credentials = (
                    session.query(CredentialModel)
                    .filter(CredentialModel.credential_id.in_(uuids))
                    .all()
                )

                if len(credentials) != len(uuids):
                    found_ids = {cred.credential_id for cred in credentials}
                    missing = [str(uid) for uid in uuids if uid not in found_ids]
                    raise CredentialResolutionError(
                        f"Credentials not found: {missing}"
                    )

                resolved = []
                for cred in credentials:
                    try:
                        decrypted_secret = decrypt_secret(cred.secret_encrypted)
                        resolved.append(
                            ResolvedCredential(
                                type=cred.type,
                                username=cred.username,
                                secret=decrypted_secret,
                                scope=cred.scope,
                            )
                        )
                        logger.debug(
                            "Credential resolved",
                            credential_id=str(cred.credential_id),
                            type=cred.type,
                            scope=cred.scope,
                        )
                    except CryptoError as e:
                        raise CredentialResolutionError(
                            f"Failed to decrypt credential {cred.credential_id}: {e}"
                        )

                logger.info(
                    "Credentials resolved by IDs",
                    credential_count=len(resolved),
                )
                return resolved

        except CredentialResolutionError:
            raise
        except Exception as e:
            raise CredentialResolutionError(f"Database error resolving credentials: {e}")

    def resolve_for_target(
        self,
        credential_ids: List[str],
        target: str,
    ) -> List[ResolvedCredential]:
        """
        Resolve credentials and filter to only those matching the target scope.

        Args:
            credential_ids: List of credential IDs to resolve
            target: Target to filter credentials for

        Returns:
            List of credentials whose scope matches the target

        Example:
            >>> resolver.resolve_for_target(
            ...     ["uuid1", "uuid2"],
            ...     "api.example.com"
            ... )
            [ResolvedCredential(scope="*.example.com"), ...]
        """
        all_credentials = self.resolve_by_ids(credential_ids)
        matched = filter_credentials_for_target(all_credentials, target)

        if all_credentials and not matched:
            logger.warn(
                "No credentials matched target scope",
                target=target,
                total_credentials=len(all_credentials),
                scopes=[c.scope for c in all_credentials],
            )

        return matched

    def resolve_for_targets(
        self,
        credential_ids: List[str],
        targets: List[str],
    ) -> Dict[str, List[ResolvedCredential]]:
        """
        Resolve credentials and group by matching targets.

        Args:
            credential_ids: List of credential IDs to resolve
            targets: List of targets to filter credentials for

        Returns:
            Dict mapping target -> list of matching credentials

        Example:
            >>> resolver.resolve_for_targets(
            ...     ["uuid1", "uuid2"],
            ...     ["example.com", "10.0.0.1"]
            ... )
            {
                "example.com": [cred_with_scope_example_com, cred_with_scope_wildcard],
                "10.0.0.1": [cred_with_scope_10_cidr, cred_with_scope_wildcard],
            }

        Behavior:
            - Credentials with scope "*" match all targets
            - Credentials with specific scope match only matching targets
            - Targets with no matching credentials get empty list
        """
        if not credential_ids:
            return {target: [] for target in targets}

        all_credentials = self.resolve_by_ids(credential_ids)
        result: Dict[str, List[ResolvedCredential]] = {}

        for target in targets:
            matched = filter_credentials_for_target(all_credentials, target)
            result[target] = matched

            if all_credentials and not matched:
                logger.warn(
                    "No credentials matched target scope",
                    target=target,
                    total_credentials=len(all_credentials),
                )

        matched_targets = sum(1 for creds in result.values() if creds)
        logger.info(
            "Credentials resolved per target",
            total_targets=len(targets),
            targets_with_credentials=matched_targets,
            total_credentials=len(all_credentials),
        )

        return result


credential_resolver = CredentialResolver()
