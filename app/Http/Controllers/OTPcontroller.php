<?php

namespace App\Http\Controllers;

use App\Constants\MessageConstants;
use App\Traits\ApiResponseTrait;
use Illuminate\Http\Request;
use SadiqSalau\LaravelOtp\Facades\Otp;

class OTPcontroller extends Controller
{
    use ApiResponseTrait;

    public function verify(Request $request)
    {
        $request->validate([
            'email'    => ['required', 'string', 'email', 'max:255'],
            'code'     => ['required', 'string']
        ]);

        $otp = Otp::identifier($request->email)->attempt($request->code);

        if ($otp['status'] != Otp::OTP_PROCESSED) {
            abort(403, __($otp['status']));
            
        }

        return $this->apiResponse($otp['status'], MessageConstants::QUERY_EXECUTED, 200);
    }

    public function resend(Request $request)
    {
        $request->validate([
            'email'    => ['required', 'string', 'email', 'max:255']
        ]);

        $otp = Otp::identifier($request->email)->update();

        if ($otp['status'] != Otp::OTP_SENT) {
            abort(403, __($otp['status']));
        }
        return $this->apiResponse($otp['status'], MessageConstants::QUERY_EXECUTED, 200);
    }
}
