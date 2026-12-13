package iam.maggot.keycloak;

import java.util.List;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;

public final class DeviceSessionExpiryMapper extends AbstractOIDCProtocolMapper implements OIDCIDTokenMapper {
    @Override
    public String getId() {
        return "maggot-iam-device-session-expiry";
    }

    @Override
    public String getDisplayCategory() {
        return "Token mapper";
    }

    @Override
    public String getDisplayType() {
        return "Maggot IAM device session expiry";
    }

    @Override
    public String getHelpText() {
        return "Adds the absolute Keycloak browser session expiry to the Maggot IAM ID token.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mapper, UserSessionModel userSession,
                            KeycloakSession session, ClientSessionContext clientSession) {
        RealmModel realm = userSession.getRealm();
        int lifetime = realm.getSsoSessionMaxLifespan();
        if (realm.isRememberMe() && userSession.isRememberMe() && realm.getSsoSessionMaxLifespanRememberMe() > 0) {
            lifetime = realm.getSsoSessionMaxLifespanRememberMe();
        }
        token.getOtherClaims().put("iam_session_expires_at", (long) userSession.getStarted() + lifetime);
    }
}
