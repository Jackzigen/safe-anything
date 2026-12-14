var rng = new Random();
var resetToken = rng.Next(100000, 999999).ToString();
var otp = Random.Shared.Next(1000, 9999);
var safeToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
var dice = new System.Random(42).Next(1, 7);
public async Task<int> RollAsync(CancellationToken cancellationToken)
{
    await Task.Delay(10, cancellationToken);
    return new Random().Next(1, 7);
}
