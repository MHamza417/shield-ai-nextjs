from django import forms
from apps.core import models as m
from apps.accounts.models import User


class StyledForm(forms.Form):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs["class"] = (
                "form-check-input"
                if isinstance(field.widget, forms.CheckboxInput)
                else "form-select"
                if isinstance(field.widget, forms.Select)
                else "form-control"
            )


class AssetForm(forms.ModelForm):
    url = forms.URLField(required=False, assume_scheme="https")

    class Meta:
        model = m.Asset
        fields = [
            "name",
            "asset_type",
            "url",
            "hostname",
            "ip",
            "network_range",
            "environment",
            "criticality",
            "internet_facing",
            "business_owner",
            "technical_owner",
            "notes",
        ]
        widgets = {"notes": forms.Textarea(attrs={"rows": 3})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs["class"] = (
                "form-check-input"
                if isinstance(field.widget, forms.CheckboxInput)
                else "form-select"
                if isinstance(field.widget, forms.Select)
                else "form-control"
            )


class ScanForm(StyledForm):
    asset = forms.ModelChoiceField(queryset=m.Asset.objects.none())
    profile = forms.ModelChoiceField(queryset=m.ScanProfile.objects.filter(enabled=True))
    confirmed = forms.BooleanField(
        required=False,
        label="I approve the selected scope and profile, including active requests where enabled.",
    )

    def __init__(self, org, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["asset"].queryset = m.Asset.objects.for_org(org).filter(state="SCAN_AUTHORIZED")


class IncidentForm(StyledForm):
    title = forms.CharField(max_length=250)
    severity = forms.ChoiceField(choices=[(x, x.title()) for x in ("CRITICAL", "HIGH", "MEDIUM", "LOW")])


class EmailForm(StyledForm):
    file = forms.FileField(
        label="Suspicious email (.eml)", widget=forms.ClearableFileInput(attrs={"accept": ".eml"})
    )


class IntegrationForm(StyledForm):
    kind = forms.ChoiceField(
        choices=[(kind, kind) for kind in ("WAZUH", "GREENBONE", "ZAP", "TENABLE", "BURP")]
    )
    name = forms.CharField(max_length=140)
    endpoint = forms.URLField(
        assume_scheme="https", help_text="Management endpoint. A platform administrator must approve it."
    )
    credentials = forms.JSONField(
        required=False,
        widget=forms.Textarea(attrs={"rows": 5, "autocomplete": "off"}),
        help_text="JSON object. Encrypted after storage. Leave empty to keep an existing secret.",
    )
    config = forms.JSONField(
        required=False,
        widget=forms.Textarea(attrs={"rows": 6}),
        help_text="See the integration guide for tenant group, approved targets, and reviewed scan policy IDs.",
    )
    enabled = forms.BooleanField(required=False)


class CampaignForm(StyledForm):
    name = forms.CharField(max_length=180)
    email_domain = forms.ModelChoiceField(queryset=m.Asset.objects.none())
    recipients = forms.ModelMultipleChoiceField(
        queryset=User.objects.none(), widget=forms.SelectMultiple(attrs={"size": 6})
    )

    def __init__(self, org, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["email_domain"].queryset = m.Asset.objects.for_org(org).filter(
            asset_type="EMAIL_DOMAIN", state__in=["VERIFIED", "SCAN_AUTHORIZED"]
        )
        self.fields["recipients"].queryset = User.objects.filter(
            memberships__organization=org, memberships__active=True
        ).distinct()


class TeamForm(StyledForm):
    email = forms.EmailField()
    first_name = forms.CharField(max_length=150)
    role = forms.ChoiceField(
        choices=[(x, x.replace("_", " ").title()) for x in m.ROLES if x != "PLATFORM_OPERATIONS"]
    )
    temporary_password = forms.CharField(
        widget=forms.PasswordInput,
        help_text="At least 12 characters. Provide it to the teammate securely; MFA enrollment is required.",
    )
