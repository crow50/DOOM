"""WTForms definitions - the server-side half of input validation.

Every bound here comes from ``validation.py``.  Nothing in this file invents a
number, so tightening a limit in one place tightens it in the form, the HTML,
the ORM column and the database CHECK together.

These forms are also the defence against mass assignment (T-10).  Views build
model objects field by field from a validated form, never by splatting
``request.form``.  A request that adds ``owner_id=<someone-else>`` or
``visibility=shared`` finds no field to bind to, so the value is simply
discarded - not filtered out, but never read in the first place.
"""

from __future__ import annotations

from datetime import date, timedelta
from urllib.parse import urlparse
from zoneinfo import available_timezones

from flask_wtf import FlaskForm
from wtforms import (
    BooleanField,
    DateField,
    HiddenField,
    IntegerField,
    PasswordField,
    SelectField,
    StringField,
    TextAreaField,
)
from wtforms import SubmitField as _SubmitField
from wtforms.validators import (
    DataRequired,
    Email,
    InputRequired,
    Length,
    NumberRange,
    Optional,
    Regexp,
    ValidationError,
)

from . import validation as v
from .security.passwords import PasswordPolicyError, check_policy


def strip(value):
    """WTForms filter: trim surrounding whitespace, leave a non-string (None) alone."""
    return value.strip() if isinstance(value, str) else value


def empty_to_none(value):
    """WTForms filter: an empty value is stored as NULL, not as an empty string.

    Put after :func:`strip`, so a field holding only spaces counts as empty. Filters
    run on submitted data and on the ``obj=`` prefill alike; a field whose model
    value is None stays None and renders blank.
    """
    return value or None


#: Optional free text, stored as NULL when blank. Required text (a name that must
#: exist, a holder) takes ``strip`` alone: it has no empty case to turn into NULL.
OPTIONAL_TEXT = (strip, empty_to_none)
REQUIRED_TEXT = (strip,)


class SubmitField(_SubmitField):
    """A submit button with no id.

    WTForms ids a field by its name, so every form's button rendered as
    id="submit" and a page with several forms repeated it (#216). Nothing
    targets a button by id, and a button needs no label, so the id is dropped
    rather than made unique. False tells the widget to leave the attribute out.
    """

    def __call__(self, **kwargs):
        kwargs.setdefault("id", False)
        return super().__call__(**kwargs)


class SafeUrl:
    """Validate a URL against the scheme allowlist.

    WTForms' own ``URL`` validator is a regex and accepts schemes we must
    refuse.  ``javascript:alert(1)`` in an href is stored XSS the moment a
    user clicks it, and ``data:text/html,...`` is the same problem wearing a
    different hat.  Allowlisting http and https means anything exotic is
    rejected without having to enumerate it.
    """

    def __init__(self, message: str | None = None):
        self.message = message or "Enter a valid http:// or https:// address."

    def __call__(self, form, field):
        if not field.data:
            return

        try:
            parsed = urlparse(field.data.strip())
        except ValueError:
            raise ValidationError(self.message) from None

        if parsed.scheme.lower() not in v.URL_SCHEMES:
            raise ValidationError(self.message)

        if not parsed.netloc:
            raise ValidationError(self.message)

        # user:password@host in a stored link is either a leaked credential or
        # an attempt to disguise the real destination behind a familiar name.
        if "@" in parsed.netloc:
            raise ValidationError("Remove the credentials from that URL.")


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

class RegisterForm(FlaskForm):
    username = StringField(
        "Username",
        # Filters run BEFORE validators, which matters here: USERNAME_RE only
        # matches lowercase, so without normalising first, typing "Alice"
        # would be rejected as containing illegal characters instead of being
        # folded to "alice". Normalising first also means the uniqueness check
        # below compares canonical forms, so a Unicode lookalike cannot slip
        # past by failing an earlier validator and never reaching it.
        filters=[v.normalize_username],
        validators=[
            DataRequired(message="Choose a username."),
            Length(min=v.USERNAME_MIN, max=v.USERNAME_MAX),
            Regexp(
                v.USERNAME_RE,
                message="Use letters, numbers, dots, dashes and underscores only.",
            ),
        ],
    )
    #: data-password-meter opts this field into the client-side strength meter
    #: and reveal toggle (ASVS 2.1.8, 2.1.12).  Both are hints; security/
    #: passwords.py remains the only authority on what is acceptable.
    password = PasswordField(
        "Password",
        validators=[InputRequired(), Length(min=v.PASSWORD_MIN, max=v.PASSWORD_MAX)],
        render_kw={
            "data-password-meter": "1",
            # The meter reads its length floor from here, so the only literal
            # is validation.PASSWORD_MIN.
            "data-min-length": str(v.PASSWORD_MIN),
            "autocomplete": "new-password",
        },
    )
    confirm = PasswordField("Confirm password", validators=[InputRequired()])
    submit = SubmitField("Create account")

    def validate_username(self, field) -> None:
        # Normalise before the uniqueness check so Unicode lookalikes cannot
        # produce a visually identical second account.
        field.data = v.normalize_username(field.data)
        if not v.is_valid_username(field.data):
            raise ValidationError("That username is not allowed.")

    def validate_password(self, field) -> None:
        try:
            check_policy(field.data, username=self.username.data)
        except PasswordPolicyError as exc:
            raise ValidationError(str(exc)) from exc

    def validate_confirm(self, field) -> None:
        if field.data != self.password.data:
            raise ValidationError("The two passwords do not match.")


class LoginForm(FlaskForm):
    # Deliberately loose: no Regexp, no Length.  Strict validation here would
    # reject a malformed username before the password is ever checked, and the
    # difference in response time and message would be an enumeration oracle.
    # Every attempt must take the same path (T-02).
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[InputRequired()])
    next = HiddenField()
    submit = SubmitField("Sign in")


class ProfileForm(FlaskForm):
    """Optional profile details.

    Every field is optional, because none of it is needed to run an inventory.
    Data that is not collected cannot leak, so the form asks for the minimum
    that makes an activity trail readable and stops there.
    """

    display_name = StringField(
        "Display name",
        filters=OPTIONAL_TEXT,
        validators=[Optional(), Length(max=v.DISPLAY_NAME_MAX)],
        description="Shown instead of your username in activity history.",
    )
    email = StringField(
        "Email",
        filters=[v.normalize_email],
        validators=[Optional(), Length(max=v.EMAIL_MAX), Email()],
        description=(
            "Optional. Once verified (when email delivery is enabled), this "
            "address can be used to reset a forgotten password."
        ),
    )
    timezone = SelectField(
        "Timezone",
        choices=[],
        filters=OPTIONAL_TEXT,
        validators=[Optional()],
        description="Used to show timestamps in your local time.",
    )
    current_password = PasswordField(
        "Your password",
        validators=[Optional()],
        description=(
            "Required only when you change the email address. An address is "
            "the field an attacker with a borrowed session would change first "
            "if it ever became a way back into the account."
        ),
    )
    submit = SubmitField("Save profile")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Built from the system zone database, so the choice list is an
        # allowlist rather than free text reaching a formatter.
        self.timezone.choices = [("", "- UTC -")] + [
            (name, name) for name in sorted(available_timezones())
        ]


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current password", validators=[InputRequired()])
    new_password = PasswordField(
        "New password",
        validators=[InputRequired(), Length(min=v.PASSWORD_MIN, max=v.PASSWORD_MAX)],
        render_kw={
            "data-password-meter": "1",
            # The meter reads its length floor from here, so the only literal
            # is validation.PASSWORD_MIN.
            "data-min-length": str(v.PASSWORD_MIN),
            "autocomplete": "new-password",
        },
    )
    confirm = PasswordField("Confirm new password", validators=[InputRequired()])
    submit = SubmitField("Change password")

    def validate_new_password(self, field) -> None:
        try:
            check_policy(field.data)
        except PasswordPolicyError as exc:
            raise ValidationError(str(exc)) from exc

    def validate_confirm(self, field) -> None:
        if field.data != self.new_password.data:
            raise ValidationError("The two passwords do not match.")


class ResetPasswordForm(FlaskForm):
    """Use a one-time code the operator issued to set a new password (CONTROL-6.4.3)."""

    username = StringField("Username", filters=[v.normalize_username], validators=[DataRequired()])
    code = StringField("Reset code", filters=[lambda x: (x or "").strip()], validators=[DataRequired()])
    new_password = PasswordField(
        "New password",
        validators=[InputRequired(), Length(min=v.PASSWORD_MIN, max=v.PASSWORD_MAX)],
        render_kw={"data-password-meter": "1", "data-min-length": str(v.PASSWORD_MIN),
                   "autocomplete": "new-password"},
    )
    confirm = PasswordField("Confirm new password", validators=[InputRequired()])
    submit = SubmitField("Set the new password")

    def validate_confirm(self, field) -> None:
        if field.data != self.new_password.data:
            raise ValidationError("The two passwords do not match.")


class EmailVerifyForm(FlaskForm):
    """Enter the one-time verification code sent to the account's email (#371)."""

    code = StringField(
        "Verification code",
        filters=[strip],
        validators=[DataRequired(message="Enter the verification code sent to your email.")],
        render_kw={"autocomplete": "one-time-code"},
    )
    submit = SubmitField("Verify email")


class EmailSendVerificationForm(FlaskForm):
    """Trigger sending a fresh verification code to the account's email (#371)."""

    submit = SubmitField("Send verification code")


class ResetRequestForm(FlaskForm):
    """Request a password-reset link for a verified email address (#371)."""

    email = StringField(
        "Email address",
        filters=[v.normalize_email],
        validators=[DataRequired(), Length(max=v.EMAIL_MAX), Email()],
        render_kw={"autocomplete": "email"},
    )
    submit = SubmitField("Send reset link")


class EmailResetPasswordForm(FlaskForm):
    """Complete an email password reset using the single-use token (#371)."""

    token = StringField(
        "Reset token",
        filters=[strip],
        validators=[DataRequired(message="Enter or open the reset token from your email."), Length(max=128)],
        render_kw={"autocomplete": "off"},
    )
    new_password = PasswordField(
        "New password",
        validators=[InputRequired(), Length(min=v.PASSWORD_MIN, max=v.PASSWORD_MAX)],
        render_kw={
            "data-password-meter": "1",
            "data-min-length": str(v.PASSWORD_MIN),
            "autocomplete": "new-password",
        },
    )
    confirm = PasswordField("Confirm new password", validators=[InputRequired()])
    submit = SubmitField("Set the new password")

    def validate_confirm(self, field) -> None:
        if field.data != self.new_password.data:
            raise ValidationError("The two passwords do not match.")


# ---------------------------------------------------------------------------
# Passkeys (WebAuthn / FIDO2, #372)
# ---------------------------------------------------------------------------

class PasskeyRegisterForm(FlaskForm):
    """Re-authenticate before starting a WebAuthn passkey registration (#372)."""

    name = StringField(
        "Passkey name",
        filters=REQUIRED_TEXT,
        validators=[DataRequired(), Length(min=1, max=v.PASSKEY_NAME_MAX)],
        description="A name to recognise this device (for example, MacBook Touch ID or YubiKey).",
    )
    current_password = PasswordField(
        "Your password",
        validators=[InputRequired()],
        render_kw={"autocomplete": "current-password"},
    )
    code = StringField(
        "Authenticator code",
        filters=[strip],
        validators=[Optional()],
        description="Required when two-factor sign-in is on.",
        render_kw={"autocomplete": "one-time-code"},
    )
    sign_out_others = BooleanField("Sign out all other devices when this passkey is added")
    submit = SubmitField("Add passkey")


class PasskeyRenameForm(FlaskForm):
    """Rename one of the signed-in user's passkeys (#372)."""

    name = StringField(
        "Name",
        filters=REQUIRED_TEXT,
        validators=[DataRequired(), Length(min=1, max=v.PASSKEY_NAME_MAX)],
    )
    submit = SubmitField("Rename")


class PasskeyDeleteForm(FlaskForm):
    """Re-authenticate before removing a passkey (#372)."""

    current_password = PasswordField(
        "Your password",
        validators=[InputRequired()],
        render_kw={"autocomplete": "current-password"},
    )
    submit = SubmitField("Remove passkey")


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

class LocationForm(FlaskForm):
    name = StringField(
        "Name",
        filters=REQUIRED_TEXT,
        validators=[DataRequired(), Length(min=1, max=v.LOCATION_NAME_MAX)],
    )
    # SelectField validates against its own choices, so an arbitrary kind
    # cannot reach the database even though the field is user-supplied.
    #
    # The description travels in the option label: the difference between a
    # zone and a shelf has to be visible at the moment of choosing, or it is
    # not really a distinction. The previous six-term vocabulary asked users
    # to guess whether a container was a "bin" or a "tote" with nothing on
    # screen to decide it.
    kind = SelectField(
        "Kind",
        choices=[
            (k, f"{v.LOCATION_KIND_LABELS[k]} - {v.LOCATION_KIND_DESCRIPTIONS[k]}")
            for k in v.LOCATION_KINDS
        ],
        validators=[DataRequired()],
    )
    parent_id = SelectField("Inside", choices=[], validators=[Optional()])

    #: Only meaningful on a site. Also the most sensitive field in the
    #: application - see the note in models.Location.address.
    address = TextAreaField(
        "Address",
        filters=OPTIONAL_TEXT,
        validators=[Optional(), Length(max=v.ADDRESS_MAX)],
        description="Only used for sites. Never shown on a shared page.",
    )
    notes = TextAreaField(
        "Notes", filters=OPTIONAL_TEXT, validators=[Optional(), Length(max=v.NOTES_MAX)]
    )
    submit = SubmitField("Save")

    def validate_address(self, field) -> None:
        # An address on a bin is meaningless, and storing sensitive data that
        # serves no purpose is the cheapest kind of mistake to avoid.
        if field.data and self.kind.data not in v.ADDRESSABLE_KINDS:
            raise ValidationError(
                "An address belongs on a site, not on a "
                f"{v.LOCATION_KIND_LABELS.get(self.kind.data, self.kind.data).lower()}."
            )


class BarcodeField(StringField):
    """A barcode, validated to a short allowlist of letters, digits and . _ - or rejected.

    See validation.BARCODE_RE for why this is a hard allowlist rather than a
    sanitiser: a barcode is attacker-controlled input arriving through a
    camera, and a stored hostile value is only a delayed one (T-43).
    """

    def pre_validate(self, form) -> None:
        if not self.data:
            return
        candidate = self.data.strip()
        if not v.BARCODE_RE.match(candidate):
            raise ValidationError(
                f"That is not a valid barcode. Use {v.BARCODE_MIN} to {v.BARCODE_MAX} letters, digits, "
                "dots, hyphens or underscores, with no spaces."
            )
        self.data = candidate


def _today_for_user() -> date:
    """Today as the signed-in person counts it: a due date is the end of their local day."""
    from .localtime import _current_zone_name, to_local
    from .models import utcnow

    return to_local(utcnow(), _current_zone_name()).date()


class WholeNumberField(IntegerField):
    """An integer field that says one thing when the text is not a number.

    WTForms runs the range check even after the text failed to parse, so "abc" gave
    "Not a valid integer value." followed by "Number must be between 0 and 1000000."
    One clear sentence replaces both (#302).
    """

    def process_formdata(self, valuelist):
        try:
            super().process_formdata(valuelist)
        except ValueError:
            self.data = None
            raise ValueError("Enter a whole number, such as 3.") from None

    def validate(self, form, extra_validators=()):
        blank = not any(str(raw).strip() for raw in (self.raw_data or []))
        if self.process_errors and not blank:
            self.errors = list(self.process_errors)
            return False
        if blank:
            # An empty box is not a bad number: Optional and InputRequired decide what it means.
            self.process_errors = ()
        return super().validate(form, extra_validators)


class QuickCaptureForm(FlaskForm):
    """The one Add item form (#342): a photo and a name, with details on request.

    Every required field is a decision, and decisions are the scarce resource -
    that is the whole premise of the name. The one rule is enforced in the
    view rather than here, because it spans two tables: an item needs a name
    OR a photo, and the photo lives in ``attachments``.

    Quantity, description, location and barcode sit under "More details" and
    all are optional; an empty quantity means one.
    """

    name = StringField(
        "Name", filters=OPTIONAL_TEXT, validators=[Optional(), Length(max=v.ITEM_NAME_MAX)]
    )
    quantity = WholeNumberField(
        "Quantity",
        validators=[Optional(), NumberRange(min=v.QUANTITY_MIN, max=v.QUANTITY_MAX)],
        default=1,
    )
    description = TextAreaField(
        "Description", filters=OPTIONAL_TEXT,
        validators=[Optional(), Length(max=v.DESCRIPTION_MAX)],
    )
    location_id = SelectField("Location", choices=[], validators=[Optional()])
    barcode = BarcodeField("Barcode", validators=[Optional()])
    submit = SubmitField("Add item")


class ItemForm(FlaskForm):
    name = StringField(
        "Name", filters=OPTIONAL_TEXT, validators=[Optional(), Length(max=v.ITEM_NAME_MAX)]
    )
    barcode = BarcodeField("Barcode", validators=[Optional()])
    description = TextAreaField(
        "Description", filters=OPTIONAL_TEXT,
        validators=[Optional(), Length(max=v.DESCRIPTION_MAX)],
    )
    quantity = WholeNumberField(
        "Quantity",
        validators=[
            InputRequired(),
            NumberRange(min=v.QUANTITY_MIN, max=v.QUANTITY_MAX),
        ],
        default=1,
    )
    location_id = SelectField("Location", choices=[], validators=[Optional()])
    submit = SubmitField("Save")


class QuantityAdjustForm(FlaskForm):
    """Record a movement rather than overwrite a count.

    ``delta`` is signed: the view applies it atomically in SQL so two
    simultaneous scans of the same bin cannot lose an update (T-15).
    """

    delta = WholeNumberField(
        "Change by",
        validators=[
            InputRequired(message="Enter how much to add or take away, such as -1 or +5."),
            NumberRange(min=-v.QUANTITY_MAX, max=v.QUANTITY_MAX),
        ],
    )

    def validate_delta(self, field) -> None:
        if field.data == 0:
            raise ValidationError("Enter a change that is not zero, such as -1 or +5.")
    reason = StringField(
        "Reason", filters=OPTIONAL_TEXT,
        validators=[Optional(), Length(max=v.MOVEMENT_REASON_MAX)],
    )
    submit = SubmitField("Apply")


class CheckoutForm(FlaskForm):
    """Sign an item out to someone.

    The holder is free text because they usually are not an account on this
    instance - a contractor, a crew, a job number. Bounded and escaped like
    any other user string.
    """

    holder_name = StringField(
        "Checked out to",
        filters=REQUIRED_TEXT,
        validators=[DataRequired(), Length(min=1, max=v.HOLDER_NAME_MAX)],
    )
    quantity = WholeNumberField(
        "How many",
        validators=[InputRequired(), NumberRange(min=1, max=v.QUANTITY_MAX)],
        default=1,
    )
    due_back_at = DateField("Due back", validators=[Optional()])
    note = StringField(
        "Note", filters=OPTIONAL_TEXT,
        validators=[Optional(), Length(max=v.CHECKOUT_NOTE_MAX)],
    )
    submit = SubmitField("Check out")

    def validate_due_back_at(self, field) -> None:
        # Bounded rather than ruled: this stops a typo becoming a due date in
        # the year 9999, which then sorts oddly and never alerts.
        if field.data is None:
            return
        if field.data < _today_for_user():
            raise ValidationError("That due date has already passed.")
        limit = date.today() + timedelta(days=v.CHECKOUT_MAX_DAYS)
        if field.data > limit:
            raise ValidationError("That due date is too far in the future.")


class QuickCheckoutForm(FlaskForm):
    """The one-field checkout on list rows (#276): who has it."""

    holder_name = StringField(
        "Checked out to",
        filters=REQUIRED_TEXT,
        validators=[DataRequired(), Length(min=1, max=v.HOLDER_NAME_MAX)],
    )


class ReturnForm(FlaskForm):
    """Check an item back in."""

    note = StringField(
        "Note", filters=OPTIONAL_TEXT,
        validators=[Optional(), Length(max=v.CHECKOUT_NOTE_MAX)],
    )
    submit = SubmitField("Return")


class MoveItemForm(FlaskForm):
    location_id = SelectField("Move to", choices=[], validators=[DataRequired()])
    reason = StringField(
        "Reason", filters=OPTIONAL_TEXT,
        validators=[Optional(), Length(max=v.MOVEMENT_REASON_MAX)],
    )
    submit = SubmitField("Move")


class DocLinkForm(FlaskForm):
    label = StringField(
        "Label", filters=REQUIRED_TEXT,
        validators=[DataRequired(), Length(max=v.LINK_LABEL_MAX)],
    )
    url = StringField(
        "URL", filters=REQUIRED_TEXT,
        validators=[DataRequired(), Length(max=v.URL_MAX), SafeUrl()],
    )
    submit = SubmitField("Add link")


class SearchForm(FlaskForm):
    class Meta:
        csrf = False  # a GET search changes no state

    q = StringField("Search", validators=[Optional(), Length(max=v.SEARCH_QUERY_MAX)])


# ---------------------------------------------------------------------------
# Sharing
# ---------------------------------------------------------------------------

class ShareForm(FlaskForm):
    enabled = BooleanField("Share with a scannable link")
    pin = PasswordField(
        "Optional PIN",
        validators=[Optional(), Length(min=v.SHARE_PIN_MIN, max=v.SHARE_PIN_MAX)],
    )
    clear_pin = BooleanField("Remove the existing PIN")
    #: Only asked for when sharing is being turned on (CONTROL-7.5.3); the route checks it.
    current_password = PasswordField(
        "Your password (needed to turn sharing on)", validators=[Optional()],
        render_kw={"autocomplete": "current-password"},
    )
    # Only meaningful when sharing is being switched off: it also retires the
    # link's token, so the old URL cannot be brought back by switching sharing
    # on again. Off by default, because a printed label carries that token.
    retire = BooleanField("Also retire this link when sharing is switched off")
    # How long the link works, counted from this save. "keep" is the default so
    # saving a PIN change does not quietly reset or drop an expiry; the other
    # values are the only ones accepted, so a posted number of days that is not
    # offered here is refused rather than stored.
    expires = SelectField(
        "Link expires",
        choices=v.SHARE_EXPIRY_CHOICES,
        default=v.SHARE_EXPIRY_KEEP,
    )
    submit = SubmitField("Save sharing")


class SharePinForm(FlaskForm):
    pin = PasswordField(
        "PIN", validators=[InputRequired(), Length(max=v.SHARE_PIN_MAX)]
    )
    submit = SubmitField("Unlock")


class ShareTokenForm(FlaskForm):
    """Carries a share code from the page's URL fragment into the request body.

    The code is a capability - holding it is the whole of the authorisation -
    so ASVS 5.0.0-14.2.1 does not let it travel in the URL, where it would be
    kept in browser history, sent in Referer to anything the page links to,
    and written to every access log between here and the client.  A fragment
    is never transmitted at all, and this form is what moves the value the
    fragment carried into the POST body.

    ``Regexp`` rather than ``Length``: a wrong-shaped value is not a lookup
    that misses, it is a value that was never issued by this application, and
    it should be refused without a database round trip or an audit row.
    """

    #: A text field, not a hidden one, and that is the no-JavaScript story:
    #: the same input the script fills from the fragment is the one a visitor
    #: types the printed code into when the script never runs.
    token = StringField(
        "Share code",
        validators=[
            InputRequired(),
            # The 43-character link code, or the short code printed under the QR (a
            # signed-in member can type it; for anyone else it resolves to nothing).
            Regexp(f"^(?:{v.SHARE_TOKEN_PATTERN}|[A-Za-z0-9]{{{v.SHORT_CODE_LENGTH}}})$"),
        ],
        render_kw={
            "autocomplete": "off",
            "autocapitalize": "off",
            "autocorrect": "off",
            "spellcheck": "false",
        },
    )
    #: Not ``submit``: a control by that name shadows HTMLFormElement.submit(),
    #: and share-unlock.js submits this form from script (#206).
    open = SubmitField("Open")


class TotpForm(FlaskForm):
    """The second-factor step of sign-in, or a recovery code instead of one.

    One form with two fields rather than two forms, because the person at the
    keyboard has one question to answer - "can you prove you are you" - and
    splitting it across two pages means the one whose phone is dead has to
    guess which page they want before they can say so.
    """

    code = StringField(
        "Authentication code",
        validators=[Optional(), Length(max=16)],
        render_kw={"autocomplete": "one-time-code", "inputmode": "numeric",
                   "autocapitalize": "off", "spellcheck": "false"},
    )
    recovery_code = StringField(
        "Recovery code",
        validators=[Optional(), Length(max=32)],
        render_kw={"autocomplete": "off", "autocapitalize": "characters",
                   "spellcheck": "false"},
    )
    submit = SubmitField("Verify")


class TotpEnrolForm(FlaskForm):
    """Start enrolment. Re-authenticated, because turning a factor on from a
    borrowed session is how an attacker locks the owner out of their own
    account."""

    current_password = PasswordField(
        "Your password", validators=[InputRequired()],
        render_kw={"autocomplete": "current-password"},
    )
    submit = SubmitField("Set up an authenticator")


class TotpConfirmForm(FlaskForm):
    """Prove the authenticator works before it becomes required."""

    code = StringField(
        "Code from your authenticator",
        validators=[InputRequired(), Length(min=6, max=8)],
        render_kw={"autocomplete": "one-time-code", "inputmode": "numeric"},
    )
    #: ASVS 5.0.0-7.4.3 - the option, offered rather than imposed.
    sign_out_others = BooleanField("Sign out my other devices", default=True)
    submit = SubmitField("Turn on two-factor sign-in")


class WorkspaceActionForm(FlaskForm):
    """Nothing but the CSRF token: for a button that acts on an id taken from the URL."""


class SwitchWorkspaceForm(FlaskForm):
    workspace_id = HiddenField(validators=[InputRequired()])
    #: Where to go afterwards, for the switch offered on a not-found page (#301). Only a
    #: same-site path is followed; anything else goes to the workspace page as before.
    next = HiddenField()


class InviteForm(FlaskForm):
    """Create an invitation. The password again, because the code is a way into the data."""

    role = SelectField(
        "Role", choices=[(r, v.ROLE_LABELS[r]) for r in v.INVITE_ROLES], default="member",
        validators=[InputRequired()],
    )
    current_password = PasswordField(
        "Your password", validators=[InputRequired()],
        render_kw={"autocomplete": "current-password"},
    )
    submit = SubmitField("Create invitation")


class JoinForm(FlaskForm):
    code = StringField(
        "Invitation code", validators=[InputRequired(), Length(max=128)], filters=[strip],
        render_kw={"autocomplete": "off", "autocapitalize": "off", "spellcheck": "false"},
    )
    submit = SubmitField("Join")


class MemberRoleForm(FlaskForm):
    role = SelectField(
        "Role", choices=[(r, v.ROLE_LABELS[r]) for r in v.WORKSPACE_ROLES],
        validators=[InputRequired()],
    )
    #: Asked only when promoting to owner.
    current_password = PasswordField(
        "Your password", validators=[Optional()],
        render_kw={"autocomplete": "current-password"},
    )
    submit = SubmitField("Change")


class WorkspaceSettingsForm(FlaskForm):
    inactivity_lockout_enabled = BooleanField("Lock out members who stay away")
    inactivity_lockout_days = IntegerField(
        "Days without signing in",
        validators=[InputRequired(), NumberRange(min=1, max=v.INACTIVITY_LOCKOUT_DAYS_MAX)],
    )
    submit = SubmitField("Save")


class TotpDisableForm(FlaskForm):
    """Both factors to remove a factor.

    A password alone would mean a stolen session that has already seen the
    password can quietly drop the second factor; a code alone would mean a
    borrowed phone can. Asking for both means removing the protection needs
    everything protecting it.
    """

    current_password = PasswordField(
        "Your password", validators=[InputRequired()],
        render_kw={"autocomplete": "current-password"},
    )
    code = StringField(
        "Code from your authenticator",
        validators=[InputRequired(), Length(min=6, max=8)],
        render_kw={"autocomplete": "one-time-code", "inputmode": "numeric"},
    )
    submit = SubmitField("Turn off two-factor sign-in")


class RevokeSessionForm(FlaskForm):
    """End a session, having re-entered the password.

    ASVS 3.3.4 asks for re-authentication before terminating sessions, and the
    reason is worth stating: session termination is exactly what someone who
    has *stolen* a session would want to do — lock the real owner out of their
    own account while keeping their own foothold. Requiring the password means
    a stolen cookie alone cannot do it.
    """

    password = PasswordField(
        "Confirm your password", validators=[InputRequired()]
    )
    session_id = HiddenField()
    submit = SubmitField("End session")


class StepUpForm(FlaskForm):
    """CSRF plus the signed-in person's password (CONTROL-7.5.3).

    For the few actions that cannot be undone or that put data on the public web: emptying
    the trash, turning a share link on, issuing a new link, and deleting a location that
    still holds items. A session alone is not enough for those.
    """

    current_password = PasswordField(
        "Your password", validators=[InputRequired()], render_kw={"autocomplete": "current-password"},
    )


class ConfirmForm(FlaskForm):
    """Bare CSRF-carrying form.

    Destructive actions are POSTs with a token, never GET links - a GET that
    deletes can be triggered by an <img> tag on any page the user visits.
    """

    submit = SubmitField("Confirm")
