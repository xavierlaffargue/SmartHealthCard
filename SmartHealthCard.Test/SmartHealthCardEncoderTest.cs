using Hl7.Fhir.Model;
using SmartHealthCard.Test.Model;
using SmartHealthCard.Test.Serializers;
using SmartHealthCard.Test.Support;
using SmartHealthCard.Token;
using SmartHealthCard.Token.Model.Shc;
using SmartHealthCard.Token.Providers;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SmartHealthCard.Token.Algorithms;
using SmartHealthCard.Token.Serializers.Json;
using Xunit;

namespace SmartHealthCard.Test
{
  public class SmartHealthCardEncoderTest
  {
    [Fact]
    public void Es256Algorithm_CreatesKidAndVerifiesSignatureFromPublicCoordinates()
    {
      using ECDsa SigningKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
      CertificateRequest Request = new("CN=smart-health-card-test", SigningKey, HashAlgorithmName.SHA256);
      using X509Certificate2 Certificate = Request.CreateSelfSigned(
        DateTimeOffset.UtcNow.AddMinutes(-1),
        DateTimeOffset.UtcNow.AddMinutes(5));
      ES256Algorithm Algorithm = new(Certificate, new JsonSerializer());

      var Kid = Algorithm.GetKid();
      Assert.True(Kid.Success, Kid.ErrorMessage);

      byte[] BytesToSign = { 1, 2, 3 };
      var Signature = Algorithm.Sign(BytesToSign);
      Assert.True(Signature.Success, Signature.ErrorMessage);

      var Verification = Algorithm.Verify(BytesToSign, Signature.Value);
      Assert.True(Verification.Success, Verification.ErrorMessage);
      Assert.True(Verification.Value);
    }

    [Fact]
    public async System.Threading.Tasks.Task Create_Token_Decode_Token()
    {
      //### Prepare ######################################################

      //Get the ECC certificate from the Cert and Private key PEM files
      X509Certificate2 Certificate = CertificateSupport.GetCertificateFromPemFiles();
      //X509Certificate2 Certificate = CertificateSupport.GetCertificate(CertificateSupport.TestingThumbprint);

      //The Version of FHIR in use
      string FhirVersion = "4.0.1";

      //Get FHIR bundle
      Bundle FhirBundleResource = FhirDataSupport.GetCovid19DetectedFhirBundleExample();
      string FhirBundleJson = FhirSerializer.SerializeToJson(FhirBundleResource);
      
      //The base of the URL where a validator will retrieve the public keys from (e.g : [Issuer]/.well-known/jwks.json) 
      Uri Issuer = new("https://e1414486fce0.ngrok.io");      

      //When the Smart Health Card became valid, the from date.
      DateTimeOffset IssuanceDateTimeOffset = DateTimeOffset.Now.AddMinutes(-1);

      //The Uri for the type of VerifiableCredentials
      // Uri VerifiableCredentialType = new Uri("https://smarthealth.cards#covid19");
      List<VerifiableCredentialType> VerifiableCredentialTypeList = new()
      {
        VerifiableCredentialType.HealthCard,
        VerifiableCredentialType.Covid19
      };

      //Create the SmartHealthCardModel
      SmartHealthCardModel SmartHealthCard = new(Issuer, IssuanceDateTimeOffset,
          new VerifiableCredential(VerifiableCredentialTypeList,
            new CredentialSubject(FhirVersion, FhirBundleJson)));

      //Instantiate the SmartHealthCard Encoder
      SmartHealthCardEncoder SmartHealthCardEncoder = new();

      //This testing JwksSupport class provides us with a mocked IJwksProvider that will inject the JWKS file
      //rather than make the HTTP call to go get it from a public endpoint.
      IJwksProvider MockedIJwksProvider = JwksSupport.GetMockedIJwksProvider(Certificate, Issuer);

      //Instantiate the SmartHealthCard Decoder
      //SmartHealthCardDecoder Decoder = new SmartHealthCardDecoder();
      SmartHealthCardDecoder Decoder = new(MockedIJwksProvider);

      //### Act ##########################################################

      //Get the Smart Health Card JWS Token 

      //string SmartHealthCardJwsToken = Assert.Throws<SmartHealthCardException>(() => SmartHealthCardEncoder.GetToken(Certificate, SmartHealthCardToEncode));
      string SmartHealthCardJwsToken = await SmartHealthCardEncoder.GetTokenAsync(Certificate, SmartHealthCard);

      //File.WriteAllText(@$"C:\Temp\SMARTHealthCard\Output\SmartHealthCardJwt.json", SmartHealthCardJwsToken);


      //### Assert #######################################################

      Assert.True(!string.IsNullOrWhiteSpace(SmartHealthCardJwsToken));


      SmartHealthCardModel DecodedSmartHealthCardModle = await Decoder.DecodeAsync(SmartHealthCardJwsToken, Verify: true);

      //Check the IssuanceDate as the same to seconds precision
      DateTimeOffset ActualIssuanceDate = DecodedSmartHealthCardModle.GetIssuanceDate();
      Assert.True((IssuanceDateTimeOffset - ActualIssuanceDate).TotalSeconds < 1);      
      Assert.Equal(Issuer, DecodedSmartHealthCardModle.Issuer);
      Assert.NotNull(DecodedSmartHealthCardModle.VerifiableCredential);
      Assert.Equal(VerifiableCredentialTypeList, DecodedSmartHealthCardModle.VerifiableCredential.VerifiableCredentialTypeList);
      Assert.NotNull(DecodedSmartHealthCardModle.VerifiableCredential.CredentialSubject);
      Assert.Equal(FhirVersion, DecodedSmartHealthCardModle.VerifiableCredential.CredentialSubject.FhirVersion);      
    }

    
  }
}
